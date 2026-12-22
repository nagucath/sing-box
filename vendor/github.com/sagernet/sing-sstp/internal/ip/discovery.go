package ip

import (
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/sagernet/sing-tun/gtcpip/header"
	"github.com/sagernet/sing/common"
)

type Discovery interface {
	Update(local4, peer4, local6, peer6 netip.Addr, now time.Time)
	Deadline() time.Time
	Tick(now time.Time) []byte
	Handle(packet []byte, now time.Time) (reply []byte, handled bool)
	Configuration() Configuration
}

type Configuration struct {
	IPv6Pending   bool
	DNSPending    bool
	Addresses     []netip.Prefix
	DNS           []netip.Addr
	Routes        []netip.Prefix
	SearchDomains []string
	MTU           uint32
}

type host struct {
	mtu uint32
	v4  dhcp4Client
	v6  ipv6Host
}

func NewHost(mtu uint32) Discovery {
	return &host{mtu: mtu}
}

func (h *host) Update(local4, peer4, local6, peer6 netip.Addr, now time.Time) {
	if local4 != h.v4.local {
		h.v4 = dhcp4Client{local: local4}
		if local4.IsValid() {
			h.v4.start(h.mtu, now)
		}
	}
	if local6 != h.v6.local || peer6 != h.v6.peer {
		h.v6 = ipv6Host{local: local6, peer: peer6, mtu: h.mtu}
		if local6.IsValid() {
			h.v6.next = now
			h.v6.pendingUntil = now.Add(solicitationInterval)
			h.v6.dnsPending = true
		}
	}
}

func (h *host) Deadline() time.Time {
	return earlier(h.v4.next, h.v6.deadline())
}

func (h *host) Tick(now time.Time) []byte {
	if !h.v4.next.IsZero() && !h.v4.next.After(now) {
		return h.v4.tick(now)
	}
	if h.v6.local.IsValid() {
		return h.v6.tick(now)
	}
	return nil
}

func (h *host) Handle(packet []byte, now time.Time) ([]byte, bool) {
	switch header.IPVersion(packet) {
	case header.IPv4Version:
		if h.v4.request != nil && h.v4.handle(packet) {
			return nil, true
		}
	case header.IPv6Version:
		if h.v6.local.IsValid() {
			return h.v6.handle(packet, now, h.mtu)
		}
	}
	return nil, false
}

func (h *host) Configuration() Configuration {
	config := Configuration{MTU: h.mtu}
	if h.v4.local.IsValid() {
		config.Addresses = append(config.Addresses, netip.PrefixFrom(h.v4.local, 32))
		config.DNSPending = h.v4.request != nil && h.v4.attempts <= 1
		config.DNS = slices.Clone(h.v4.dns)
		config.Routes = slices.Clone(h.v4.routes)
		config.SearchDomains = slices.Clone(h.v4.searchDomains)
	}
	if h.v6.local.IsValid() {
		h.v6.configure(&config)
	}
	return config
}

type router struct {
	pool          *Pool
	lease         Lease
	mtu           uint32
	dns           []netip.Addr
	wins          []netip.Addr
	routes        []netip.Prefix
	searchDomains []string
	pending       [][]byte
	local4        netip.Addr
	local6        netip.Addr
	peer6         netip.Addr
	slaac         netip.Addr
	next          time.Time
}

func NewRouter(pool *Pool, lease Lease, mtu uint32, dns, wins []netip.Addr, routes []netip.Prefix, searchDomains []string) Discovery {
	return &router{
		pool:          pool,
		lease:         lease,
		mtu:           mtu,
		dns:           dns,
		wins:          wins,
		routes:        common.Map(routes, netip.Prefix.Masked),
		searchDomains: appendDomains(nil, searchDomains...),
	}
}

func (r *router) Update(local4, peer4, local6, peer6 netip.Addr, now time.Time) {
	r.local4 = local4
	if r.local6 == local6 && r.peer6 == peer6 {
		return
	}
	r.local6, r.peer6 = local6, peer6
	r.slaac = netip.Addr{}
	r.pending = nil
	r.next = time.Time{}
	if !local6.IsValid() {
		return
	}
	if peer6.IsValid() {
		address := slaac(r.lease.Peer6, peer6)
		if r.pool.ClaimIPv6(r.lease, address) {
			r.slaac = address
		}
	}
	r.next = now
}

func (r *router) Deadline() time.Time {
	return r.next
}

func (r *router) Tick(now time.Time) []byte {
	if r.next.IsZero() || r.next.After(now) {
		return nil
	}
	if len(r.pending) == 0 {
		r.advertise(netip.IPv6LinkLocalAllNodes())
	}
	return r.nextAdvertisement(now)
}

func (r *router) Handle(packet []byte, now time.Time) ([]byte, bool) {
	switch header.IPVersion(packet) {
	case header.IPv4Version:
		if r.local4.IsValid() {
			return r.handleDHCP4(packet)
		}
	case header.IPv6Version:
		if r.local6.IsValid() {
			return r.handleIPv6(packet, now)
		}
	}
	return nil, false
}

func (r *router) Configuration() Configuration {
	config := Configuration{MTU: r.mtu}
	if r.local4.IsValid() {
		config.Addresses = append(config.Addresses, netip.PrefixFrom(r.lease.Peer4, 32))
	}
	if r.local6.IsValid() {
		config.Addresses = append(config.Addresses, netip.PrefixFrom(r.lease.Peer6, 128))
		if r.slaac.IsValid() && r.slaac != r.lease.Peer6 {
			config.Addresses = append(config.Addresses, netip.PrefixFrom(r.slaac, 128))
		}
	}
	return config
}

func earlier(a, b time.Time) time.Time {
	if a.IsZero() || !b.IsZero() && b.Before(a) {
		return b
	}
	return a
}

func appendDomains(domains []string, names ...string) []string {
	for _, name := range names {
		name = strings.ToLower(strings.TrimSuffix(name, "."))
		if name != "" && !slices.Contains(domains, name) {
			domains = append(domains, name)
		}
	}
	return domains
}
