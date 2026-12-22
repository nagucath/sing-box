package transport

import (
	"cmp"
	"context"
	"iter"
	"math"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-tailscale/control"
	"github.com/sagernet/sing-tailscale/derp"
	"github.com/sagernet/sing-tailscale/internal/portmap"
	"github.com/sagernet/sing-tailscale/internal/tsaddr"
	"github.com/sagernet/sing/common"
	C "github.com/sagernet/sing/common/control"
)

type NetworkInfo struct {
	control.NetInfo
	Endpoints     []netip.AddrPort
	EndpointTypes []int
}

type networkSample struct {
	local   []netip.Addr
	servers [2]netip.AddrPort
}

const (
	endpointLocal         = 1
	endpointSTUN          = 2
	endpointMapped        = 3
	endpointSTUNLocalPort = 4
)

func (i *NetworkInfo) add(address netip.AddrPort, kind int) {
	if !address.IsValid() || address.Port() == 0 || slices.Contains(i.Endpoints, address) {
		return
	}
	i.Endpoints = append(i.Endpoints, address)
	i.EndpointTypes = append(i.EndpointTypes, kind)
}

func (i *NetworkInfo) capabilitiesChanged(previous *NetworkInfo) bool {
	return i.WorkingUDP != previous.WorkingUDP ||
		i.WorkingIPv6 != previous.WorkingIPv6 ||
		i.MappingVariesByDestIP != previous.MappingVariesByDestIP ||
		i.PCP != previous.PCP || i.PMP != previous.PMP || i.UPnP != previous.UPnP
}

type localNetwork struct {
	mtu       int
	addresses []netip.Addr
	endpoints []netip.AddrPort
}

func localAddresses(finder C.InterfaceFinder) iter.Seq2[*C.Interface, netip.Prefix] {
	return func(yield func(*C.Interface, netip.Prefix) bool) {
		interfaces := finder.Interfaces()
		for i := range interfaces {
			iface := &interfaces[i]
			if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
				continue
			}
			for _, prefix := range iface.Addresses {
				ip := prefix.Addr()
				// Wi-Fi and Ethernet may share RFC 6598 space with a tailnet.
				// Never advertise a tunnel or a tailnet ULA as a physical peer.
				if !ip.IsGlobalUnicast() || tsaddr.IPv6.Contains(ip) {
					continue
				}
				if tsaddr.IPv4.Contains(ip.Unmap()) && (iface.Flags&net.FlagBroadcast == 0 ||
					iface.Flags&net.FlagPointToPoint != 0 || strings.HasPrefix(iface.Name, "tailscale")) {
					continue
				}
				if !yield(iface, prefix) {
					return
				}
			}
		}
	}
}

func LocalPrefixes(finder C.InterfaceFinder) []netip.Prefix {
	var prefixes []netip.Prefix
	for _, prefix := range localAddresses(finder) {
		prefixes = append(prefixes, prefix.Masked())
	}
	slices.SortFunc(prefixes, netip.Prefix.Compare)
	return slices.Compact(prefixes)
}

func readLocalNetwork(finder C.InterfaceFinder) localNetwork {
	var local localNetwork
	for iface, prefix := range localAddresses(finder) {
		if iface.Flags&net.FlagPointToPoint == 0 {
			local.mtu = max(local.mtu, iface.MTU)
		}
		local.addresses = append(local.addresses, prefix.Addr())
	}
	slices.SortFunc(local.addresses, netip.Addr.Compare)
	local.addresses = slices.Compact(local.addresses)
	return local
}

type networkSurvey struct {
	env      Environment
	home     int
	derp     *derp.Client
	stun     stunClient
	onChange func(NetworkInfo)
	online   func() bool
	onSurvey func(networkSample)
	local    atomic.Pointer[NetworkInfo]
	refresh  chan struct{}
	access   sync.Mutex
	regions  *derp.Map
	active   *binding
	gateway  portmap.Config
	measured NetworkInfo
	mapping  portmap.Mapping
}

func newNetworkSurvey(env Environment, client *derp.Client, onChange func(NetworkInfo), online func() bool) *networkSurvey {
	n := &networkSurvey{
		env:      env,
		derp:     client,
		stun:     newSTUNClient(),
		onChange: onChange,
		online:   online,
		refresh:  make(chan struct{}, 1),
		gateway:  portmap.Config{DisableUPnP: true},
	}
	n.local.Store(&NetworkInfo{})
	return n
}

func (n *networkSurvey) update(regions *derp.Map, disableUPnP bool) {
	n.access.Lock()
	defer n.access.Unlock()
	if n.regions == regions && n.gateway.DisableUPnP == disableUPnP {
		return
	}
	if n.gateway.DisableUPnP != disableUPnP {
		n.gateway.DisableUPnP = disableUPnP
		n.mapping = portmap.Mapping{}
	}
	n.regions = regions
	if n.home != 0 && (regions == nil || regions.Regions[n.home] == nil) {
		n.env.Logger.Warn("DERP region ", n.home, " not found")
	}
	n.measured.PreferredDERP = n.selectHome(regions, n.measured.PreferredDERP, nil)
	n.derp.Update(regions, n.measured.PreferredDERP)
	n.snapshot()
	n.schedule()
}

func (n *networkSurvey) rebind(active *binding) {
	gateway := n.env.mappingConfig(active.sockets)
	n.access.Lock()
	gateway.DisableUPnP = n.gateway.DisableUPnP
	if gateway != n.gateway {
		n.mapping = portmap.Mapping{}
		n.gateway = gateway
	}
	rebound := n.active != nil
	n.active = active
	n.measured.Endpoints = nil
	n.measured.EndpointTypes = nil
	n.snapshot()
	n.access.Unlock()
	if rebound {
		n.derp.CheckConnections()
	}
	n.schedule()
}

func (n *networkSurvey) schedule() {
	select {
	case n.refresh <- struct{}{}:
	default:
	}
}

func (n *networkSurvey) run(ctx context.Context) {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	var fullSurvey time.Time
	var mapper portMapper
	defer func() {
		mapper.close()
		n.access.Lock()
		n.active = nil
		n.mapping = portmap.Mapping{}
		n.access.Unlock()
	}()
	var reported NetworkInfo
	notify := func() {
		info := n.local.Load()
		capabilitiesChanged := info.capabilitiesChanged(&reported)
		endpointsChanged := !slices.Equal(info.Endpoints, reported.Endpoints) || !slices.Equal(info.EndpointTypes, reported.EndpointTypes)
		if capabilitiesChanged || info.DERPLatency != nil && reported.DERPLatency == nil {
			n.env.Logger.Debug("network: UDP=", info.WorkingUDP, " IPv6=", info.WorkingIPv6, " mapping varies by destination=", info.MappingVariesByDestIP, " PCP=", info.PCP, " PMP=", info.PMP, " UPnP=", info.UPnP)
		}
		if endpointsChanged {
			n.env.Logger.Trace("local endpoints: [", strings.Join(common.Map(info.Endpoints, netip.AddrPort.String), " "), "]")
		}
		if capabilitiesChanged || endpointsChanged || info.PreferredDERP != reported.PreferredDERP {
			n.onChange(*info)
		}
		reported = *info
	}
	for {
		select {
		case <-ctx.Done():
			return
		case mapping := <-mapper.updates:
			n.access.Lock()
			if mapper.config == n.gateway {
				n.mapping = mapping
				n.snapshot()
			}
			n.access.Unlock()
			notify()
			continue
		case <-n.refresh:
			fullSurvey = time.Time{}
		case <-ticker.C:
		}
		n.access.Lock()
		active, regions, gateway := n.active, n.regions, n.gateway
		n.access.Unlock()
		if active == nil || active.ctx.Err() != nil {
			continue
		}
		mapper.update(ctx, n.env, gateway)
		notify()
		measureAll := time.Since(fullSurvey) >= 10*time.Minute
		report, servers := n.survey(active, regions, n.local.Load(), measureAll)
		n.access.Lock()
		if active.ctx.Err() != nil || regions != n.regions {
			n.access.Unlock()
			continue
		}
		n.measured = report
		n.derp.Update(regions, report.PreferredDERP)
		n.snapshot()
		n.access.Unlock()
		if measureAll && (report.WorkingUDP || report.PreferredDERP != 0) {
			fullSurvey = time.Now()
		}
		if n.onSurvey != nil {
			n.onSurvey(networkSample{local: active.local.addresses, servers: servers})
		}
		notify()
	}
}

func (n *networkSurvey) snapshot() {
	if n.active == nil {
		return
	}
	info := NetworkInfo{NetInfo: n.measured.NetInfo}
	if mapping := n.mapping; mapping.Address.IsValid() {
		info.HavePortMap = true
		info.PCP = mapping.Protocol == portmap.PCP
		info.PMP = mapping.Protocol == portmap.PMP
		info.UPnP = mapping.Protocol == portmap.UPnP
		info.add(mapping.Address, endpointMapped)
	}
	for i, address := range n.measured.Endpoints {
		info.add(address, n.measured.EndpointTypes[i])
	}
	for _, address := range n.active.local.endpoints {
		info.add(address, endpointLocal)
	}
	n.local.Store(&info)
}

type measurement struct {
	region  int
	latency time.Duration
	server  netip.AddrPort
	mapped  netip.AddrPort
}

func (n *networkSurvey) survey(active *binding, regions *derp.Map, previous *NetworkInfo, measureAll bool) (NetworkInfo, [2]netip.AddrPort) {
	info := NetworkInfo{NetInfo: control.NetInfo{DERPLatency: make(map[string]float64)}}
	candidates := regionsToMeasure(regions, previous, measureAll)
	n.env.Logger.Trace("probing ", len(candidates), " DERP regions (full survey=", measureAll, ")")
	results := n.measureSTUN(active, candidates)
	scores := make(map[int]float64)
	var inet4, inet6 measurement
	for _, result := range results {
		if scores[result.region] == 0 || result.latency.Seconds() < scores[result.region] {
			scores[result.region] = result.latency.Seconds()
		}
		name := strconv.Itoa(result.region)
		if result.mapped.Addr().Is4() {
			name += "-v4"
			if !info.MappingVariesByDestIP && inet4.mapped.IsValid() && inet4.server.Addr() != result.server.Addr() && inet4.mapped != result.mapped {
				n.env.Logger.Trace("different IPv4 mappings: ", inet4.server, " reported ", inet4.mapped, ", ", result.server, " reported ", result.mapped)
				info.MappingVariesByDestIP = true
			}
			if !inet4.mapped.IsValid() || result.latency < inet4.latency {
				inet4 = result
			}
		} else {
			name += "-v6"
			if !inet6.mapped.IsValid() || result.latency < inet6.latency {
				inet6 = result
			}
		}
		if current, loaded := info.DERPLatency[name]; !loaded || result.latency.Seconds() < current {
			info.DERPLatency[name] = result.latency.Seconds()
		}
	}
	info.WorkingUDP = len(results) != 0
	info.WorkingIPv6 = inet6.mapped.IsValid()
	if !info.WorkingUDP && len(candidates) > 1 && n.home == 0 {
		n.env.Logger.Trace("no STUN responses, measuring DERP latency over HTTPS")
		scores = n.measureHTTPS(active.ctx, candidates)
	}
	info.PreferredDERP = previous.PreferredDERP
	if regions != nil && active.ctx.Err() == nil {
		info.PreferredDERP = n.selectHome(regions, previous.PreferredDERP, scores)
		if n.home == 0 && (info.PreferredDERP != previous.PreferredDERP || previous.DERPLatency == nil || info.WorkingUDP != previous.WorkingUDP) {
			if latency, ok := scores[info.PreferredDERP]; ok {
				method := "STUN"
				if !info.WorkingUDP {
					method = "HTTPS"
				}
				n.env.Logger.Debug("DERP ", info.PreferredDERP, " has the lowest weighted latency (", method, " RTT ", time.Duration(latency*float64(time.Second)).Round(time.Microsecond), ")")
			} else if info.PreferredDERP != 0 {
				n.env.Logger.Debug("no latency samples for eligible regions, using fallback DERP ", info.PreferredDERP)
			}
		}
	}
	info.add(inet4.mapped, endpointSTUN)
	info.add(inet6.mapped, endpointSTUN)
	if port := active.sockets[0].LocalPort(); info.MappingVariesByDestIP && port != 0 {
		info.add(netip.AddrPortFrom(inet4.mapped.Addr(), port), endpointSTUNLocalPort)
	}
	return info, [2]netip.AddrPort{inet4.server, inet6.server}
}

func regionsToMeasure(regions *derp.Map, previous *NetworkInfo, all bool) []*derp.Region {
	if regions == nil {
		return nil
	}
	var candidates []*derp.Region
	for _, region := range regions.Regions {
		if !region.NoMeasureNoHome && len(region.Nodes) != 0 {
			candidates = append(candidates, region)
		}
	}
	if all || len(candidates) <= 3 {
		return candidates
	}
	latency := func(region *derp.Region) float64 {
		if region.RegionID == previous.PreferredDERP {
			return 0
		}
		name := strconv.Itoa(region.RegionID)
		best := math.MaxFloat64
		for _, suffix := range []string{"-v4", "-v6"} {
			if score := previous.DERPLatency[name+suffix]; score > 0 {
				best = min(score, best)
			}
		}
		return best
	}
	slices.SortFunc(candidates, func(a, b *derp.Region) int {
		return cmp.Compare(latency(a), latency(b))
	})
	return candidates[:3]
}

func (n *networkSurvey) selectHome(regions *derp.Map, previous int, latencies map[int]float64) int {
	if regions == nil {
		return 0
	}
	if n.home != 0 {
		if regions.Regions[n.home] == nil {
			return 0
		}
		return n.home
	}
	var home, fallback int
	best := math.MaxFloat64
	online := n.online == nil || n.online()
	for id, region := range regions.Regions {
		if region.NoMeasureNoHome || region.Avoid || !common.Any(region.Nodes, func(node *derp.Node) bool { return !node.STUNOnly }) {
			continue
		}
		if id == previous && !online {
			return previous
		}
		if fallback == 0 || id == previous || fallback != previous && id < fallback {
			fallback = id
		}
		score, measured := latencies[id]
		if !measured {
			continue
		}
		if params := regions.HomeParams; params != nil && params.RegionScore[id] > 0 {
			score *= params.RegionScore[id]
		}
		if id == previous {
			score *= 0.8
		}
		if score != latencies[id] {
			n.env.Logger.Trace("DERP ", id, " weighted latency: ", time.Duration(score*float64(time.Second)).Round(time.Microsecond), " (previous region=", id == previous, ")")
		}
		if score < best {
			home, best = id, score
		}
	}
	return cmp.Or(home, fallback)
}
