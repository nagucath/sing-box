package tailscale

import (
	"context"
	"maps"
	"net"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"

	"github.com/sagernet/sing-tailscale/control"
	"github.com/sagernet/sing/common"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"github.com/miekg/dns"
)

var (
	MagicDNS4 = netip.MustParseAddr("100.100.100.100")
	MagicDNS6 = netip.MustParseAddr("fd7a:115c:a1e0::53")
)

const dnsTTL = 600

func IsMagicDNS(destination netip.AddrPort) bool {
	return destination.Port() == 53 && (destination.Addr() == MagicDNS4 || destination.Addr() == MagicDNS6)
}

type DNS struct {
	Suffix           string
	SearchDomains    []string
	DefaultResolvers []*Resolver
	Routes           map[string][]*Resolver
	magic            bool
	resolvers        map[string]*Resolver
	hosts            map[string]dnsResult
	subdomains       map[string]bool
	exitNodeFilters  []string
}

type dnsResult struct {
	addresses []netip.Addr
	ptr       string
	resolvers []*Resolver
}

type Resolver struct {
	URL     *url.URL
	Server  M.Socksaddr
	config  control.Resolver
	client  *Client
	targets atomic.Pointer[[]netip.Addr]
}

func newDNS(network *control.NetworkMap, view, previous *networkView, client *Client) *DNS {
	_, suffix, _ := strings.Cut(strings.TrimSuffix(network.Self.Name, "."), ".")
	config := common.PtrValueOrDefault(network.DNS)
	d := &DNS{
		Suffix:          suffix,
		SearchDomains:   common.Map(config.Domains, dns.CanonicalName),
		Routes:          make(map[string][]*Resolver, len(config.Routes)),
		magic:           config.Proxied,
		resolvers:       make(map[string]*Resolver),
		hosts:           make(map[string]dnsResult),
		subdomains:      make(map[string]bool),
		exitNodeFilters: config.ExitNodeFilteredSet,
	}
	resolve := func(configs []control.Resolver) []*Resolver {
		var resolvers []*Resolver
		for _, resolverConfig := range configs {
			resolver := d.resolvers[resolverConfig.Addr]
			if resolver == nil {
				resolver = previous.DNS.resolvers[resolverConfig.Addr]
				if resolver == nil || !equalResolver(resolver.config, resolverConfig) || !slices.Equal(previous.routeKeys(*resolver.targets.Load()), view.routeKeys(*resolver.targets.Load())) {
					resolver = newResolver(resolverConfig, client)
				}
				if resolver == nil {
					continue
				}
				d.resolvers[resolverConfig.Addr] = resolver
			}
			resolvers = append(resolvers, resolver)
		}
		return resolvers
	}
	exitNode := view.ExitNode
	var exitProxy []control.Resolver
	if exitNode != nil && !exitNode.IsWireGuardOnly && exitNode.SupportsDNSProxy() {
		if address := exitNode.PeerAPI(network.Self); address.IsValid() {
			exitProxy = []control.Resolver{{Addr: "http://" + address.String() + "/dns-query"}}
		}
	}
	useWithExit := func(resolver control.Resolver) bool { return resolver.UseWithExitNode }
	defaultResolvers := config.Resolvers
	if len(exitProxy) != 0 {
		defaultResolvers = common.Filter(defaultResolvers, useWithExit)
		if len(defaultResolvers) == 0 {
			defaultResolvers = exitProxy
		}
	} else {
		if len(defaultResolvers) == 0 && exitNode != nil && exitNode.IsWireGuardOnly {
			defaultResolvers = exitNode.ExitNodeDNSResolvers
		}
		if len(defaultResolvers) == 0 {
			defaultResolvers = config.FallbackResolvers
		}
	}
	d.DefaultResolvers = resolve(defaultResolvers)
	for domain, resolvers := range config.Routes {
		if len(exitProxy) != 0 && len(resolvers) != 0 {
			resolvers = common.Filter(resolvers, useWithExit)
			if len(resolvers) == 0 {
				continue
			}
		}
		resolved := resolve(resolvers)
		if len(resolvers) != 0 && len(resolved) == 0 {
			continue
		}
		d.Routes[dns.CanonicalName(domain)] = resolved
	}
	if config.Proxied && suffix != "" {
		d.Routes[dns.CanonicalName(suffix)] = nil
	}
	selfIPv6Only := !slices.ContainsFunc(network.Self.Addresses, hasIPv4)
	wantAAAA := network.Self.HasCap("magicdns-aaaa")
	d.addNode(network.Self, selfIPv6Only, wantAAAA)
	for _, peer := range network.Peers {
		d.addNode(peer, selfIPv6Only, wantAAAA)
	}
	for _, record := range config.ExtraRecords {
		address, err := netip.ParseAddr(record.Value)
		if err != nil {
			continue
		}
		if record.Type != "" && !(record.Type == "A" && address.Is4() || record.Type == "AAAA" && address.Is6()) {
			continue
		}
		name := dns.CanonicalName(record.Name)
		host := d.hosts[name]
		host.addresses = append(host.addresses, address)
		d.hosts[name] = host
	}
	if d.equal(previous.DNS) {
		return previous.DNS
	}
	return d
}

func newResolver(config control.Resolver, client *Client) *Resolver {
	resolver := &Resolver{config: config, client: client}
	if strings.HasPrefix(config.Addr, "https://") || strings.HasPrefix(config.Addr, "http://") {
		serverURL, err := url.Parse(config.Addr)
		if err != nil || serverURL.Hostname() == "" {
			return nil
		}
		resolver.URL = serverURL
		resolver.Server = M.ParseSocksaddrHostPortStr(serverURL.Hostname(), serverURL.Port())
		if resolver.Server.Port == 0 {
			if serverURL.Scheme == "https" {
				resolver.Server.Port = 443
			} else {
				resolver.Server.Port = 80
			}
		}
	} else {
		resolver.Server = M.ParseSocksaddr(config.Addr)
		if !resolver.Server.IsIP() {
			return nil
		}
		if resolver.Server.Port == 0 {
			resolver.Server.Port = 53
		}
	}
	targets := config.BootstrapResolution
	if resolver.Server.IsIP() {
		targets = []netip.Addr{resolver.Server.Addr}
	}
	resolver.targets.Store(&targets)
	return resolver
}

func (r *Resolver) String() string {
	return r.config.String()
}

func (r *Resolver) Bootstrap() []netip.Addr {
	return r.config.BootstrapResolution
}

func (r *Resolver) route(address netip.Addr) N.Dialer {
	if peer, prefix := r.client.Snapshot().Route(address); peer != nil {
		r.client.runtime.Logger.Trace("dial DNS resolver ", address, " via ", prefix, " on peer ", peerName(peer))
		return r.client.runtime.PeerDialer
	}
	r.client.runtime.Logger.Trace("dial DNS resolver ", address, " directly")
	return r.client.runtime.DirectDialer
}

func (r *Resolver) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	if !destination.IsDomain() {
		return r.route(destination.Addr).DialContext(ctx, network, destination)
	}
	addresses := r.config.BootstrapResolution
	if len(addresses) == 0 {
		var err error
		addresses, err = r.client.runtime.Lookup(ctx, destination.Fqdn)
		if err != nil {
			return nil, err
		}
		r.targets.Store(&addresses)
	}
	return N.DialSerial(ctx, r, network, destination, addresses)
}

func (r *Resolver) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	return r.route(destination.Addr).ListenPacket(ctx, destination)
}

func (s *networkView) routeKeys(addresses []netip.Addr) []string {
	return common.Map(addresses, func(address netip.Addr) string {
		if peer, _ := s.Route(address); peer != nil {
			return peer.StableID
		}
		return ""
	})
}

func (d *DNS) Resolvers() []*Resolver {
	return slices.Collect(maps.Values(d.resolvers))
}

func (d *DNS) equal(other *DNS) bool {
	return d.magic == other.magic && d.Suffix == other.Suffix &&
		slices.Equal(d.SearchDomains, other.SearchDomains) &&
		slices.Equal(d.exitNodeFilters, other.exitNodeFilters) &&
		slices.Equal(d.DefaultResolvers, other.DefaultResolvers) &&
		maps.EqualFunc(d.Routes, other.Routes, slices.Equal) &&
		maps.Equal(d.subdomains, other.subdomains) &&
		maps.EqualFunc(d.hosts, other.hosts, func(a, b dnsResult) bool {
			return a.ptr == b.ptr && slices.Equal(a.addresses, b.addresses)
		})
}

func equalResolver(left, right control.Resolver) bool {
	return left.Addr == right.Addr && left.UseWithExitNode == right.UseWithExitNode &&
		slices.Equal(left.BootstrapResolution, right.BootstrapResolution)
}

func hasIPv4(prefix netip.Prefix) bool {
	return prefix.Addr().Is4()
}

func (d *DNS) addNode(node *control.Node, selfIPv6Only, wantAAAA bool) {
	if node.Name == "" {
		return
	}
	name := dns.CanonicalName(node.Name)
	if node.HasCap("dns-subdomain-resolve") {
		d.subdomains[name] = true
	}
	wantAAAA = wantAAAA || selfIPv6Only || !slices.ContainsFunc(node.Addresses, hasIPv4)
	var host dnsResult
	for _, prefix := range node.Addresses {
		address := prefix.Addr()
		if address.Is4() && !selfIPv6Only || address.Is6() && wantAAAA {
			host.addresses = append(host.addresses, address)
		}
		reverse, _ := dns.ReverseAddr(address.String())
		d.hosts[reverse] = dnsResult{ptr: name}
	}
	d.hosts[name] = host
}

func (d *DNS) lookup(name string) (dnsResult, bool) {
	name = dns.CanonicalName(name)
	if address, ok := d.viaAddress(name); ok {
		return dnsResult{addresses: []netip.Addr{address}}, true
	}
	if host, loaded := d.hosts[name]; loaded {
		return host, true
	}
	var forward []*Resolver
	var local bool
	for suffix := name; ; {
		if d.subdomains[suffix] {
			return d.hosts[suffix], true
		}
		if resolvers, loaded := d.Routes[suffix]; loaded {
			if len(resolvers) == 0 {
				local = true
			} else if forward == nil {
				forward = resolvers
			}
		}
		if suffix == "." {
			break
		}
		offset, last := dns.NextLabel(suffix, 0)
		if last {
			suffix = "."
		} else {
			suffix = suffix[offset:]
		}
	}
	if local {
		return dnsResult{}, true
	}
	return dnsResult{resolvers: forward}, forward != nil
}

func (d *DNS) Exchange(message *dns.Msg, useDefault bool) (*dns.Msg, []*Resolver) {
	if len(message.Question) != 1 {
		return responseStatus(message, dns.RcodeFormatError), nil
	}
	question := message.Question[0]
	result, matched := d.lookup(question.Name)
	switch {
	case len(result.addresses) != 0:
		response := responseStatus(message, dns.RcodeSuccess)
		header := dns.RR_Header{Name: question.Name, Class: dns.ClassINET, Ttl: dnsTTL}
		for _, address := range result.addresses {
			switch {
			case question.Qtype == dns.TypeA && address.Is4():
				header.Rrtype = dns.TypeA
				response.Answer = append(response.Answer, &dns.A{Hdr: header, A: address.AsSlice()})
			case question.Qtype == dns.TypeAAAA && address.Is6():
				header.Rrtype = dns.TypeAAAA
				response.Answer = append(response.Answer, &dns.AAAA{Hdr: header, AAAA: address.AsSlice()})
			}
		}
		return response, nil
	case result.ptr != "":
		response := responseStatus(message, dns.RcodeSuccess)
		if question.Qtype == dns.TypePTR {
			response.Answer = []dns.RR{&dns.PTR{
				Hdr: dns.RR_Header{Name: question.Name, Rrtype: dns.TypePTR, Class: dns.ClassINET, Ttl: dnsTTL},
				Ptr: result.ptr,
			}}
		}
		return response, nil
	case !matched && useDefault:
		result.resolvers = d.DefaultResolvers
	}
	if len(result.resolvers) == 0 {
		return responseStatus(message, dns.RcodeNameError), nil
	}
	return nil, result.resolvers
}

func responseStatus(message *dns.Msg, rcode int) *dns.Msg {
	response := new(dns.Msg)
	response.SetRcode(message, rcode)
	response.Authoritative = true
	response.RecursionAvailable = true
	return response
}

func (d *DNS) SearchNames(name string, search bool) []string {
	if !search || dns.CountLabel(name) != 1 {
		return nil
	}
	label := dns.Fqdn(name)
	return common.Map(d.SearchDomains, func(suffix string) string {
		return label + suffix
	})
}

func (d *DNS) Preferred(name string, search bool) bool {
	if _, matched := d.lookup(name); matched {
		return true
	}
	for _, candidate := range d.SearchNames(name, search) {
		result, _ := d.lookup(candidate)
		if len(result.addresses) != 0 || len(result.resolvers) != 0 {
			return true
		}
	}
	return false
}

func (d *DNS) AllowExitQuery(name string) bool {
	name = strings.TrimSuffix(dns.CanonicalName(name), ".")
	for _, filter := range d.exitNodeFilters {
		if filter == name || strings.HasPrefix(filter, ".") && strings.HasSuffix(name, filter) {
			return false
		}
	}
	return true
}

func (d *DNS) viaAddress(name string) (netip.Addr, bool) {
	label, parent, _ := strings.Cut(name, ".")
	ip, site, ok := strings.Cut(label, "-via-")
	if !ok || parent != "" && !dns.IsSubDomain("ts.net.", parent) && !dns.IsSubDomain("tailscale.net.", parent) && parent != dns.CanonicalName(d.Suffix) {
		return netip.Addr{}, false
	}
	address, err := netip.ParseAddr(strings.ReplaceAll(ip, "-", "."))
	if err != nil || !address.Is4() {
		return netip.Addr{}, false
	}
	id, err := strconv.ParseUint(site, 0, 32)
	if err != nil {
		return netip.Addr{}, false
	}
	return MapVia(uint32(id), address), true
}
