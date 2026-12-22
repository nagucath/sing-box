package transport

import (
	"context"
	"crypto/rand"
	"maps"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-tailscale/internal/peer"
	"github.com/sagernet/sing-tailscale/key"
	"github.com/sagernet/sing/common"
	F "github.com/sagernet/sing/common/format"
)

const (
	discoveryInterval = 3 * time.Second
	pathLifetime      = 10 * time.Second
	activeLifetime    = 45 * time.Second
	probeTimeout      = 5 * time.Second
)

type path struct {
	address netip.AddrPort
	vni     uint32
	region  int
}

func (p path) String() string {
	if !p.address.IsValid() {
		return F.ToString("DERP ", p.region)
	}
	if p.vni != 0 {
		return F.ToString("peer relay ", p.address, " VNI ", p.vni)
	}
	return p.address.String()
}

type route struct {
	path
	confirmed time.Time
	latency   time.Duration
}

// Weight only the peer selection decision. Ping results remain measured RTTs.
var ipv4PathPenalty, _ = time.ParseDuration(os.Getenv("TS_DISCO_PONG_IPV4_DELAY"))

func (r route) cost(penalty time.Duration) time.Duration {
	if penalty > 0 && r.address.Addr().Is4() {
		return r.latency + penalty
	}
	return r.latency
}

func (r route) fresh(now time.Time) bool {
	return r.address.IsValid() && now.Sub(r.confirmed) < pathLifetime
}

type Peer struct {
	transport *Transport
	node      key.NodePublic
	access    sync.Mutex
	config    *peer.Config
	disco     key.DiscoPublic
	shared    key.Shared
	target    atomic.Pointer[relayTarget]
	pathState
}

type pathState struct {
	best          route
	roaming       path
	derpRegion    int
	derpReverse   bool
	probeFailed   bool
	lastActive    time.Time
	lastDiscovery time.Time
	lastReverse   time.Time
	relay         relayClient
	pending       map[[12]byte]probe
}

type probe struct {
	target path
	sent   time.Time
	result chan<- PingResult
}

type peerIndex struct {
	byNode             map[key.NodePublic]*Peer
	byDisco            map[key.DiscoPublic][]*Peer
	relayTargets       []*Peer
	disableRelayClient bool
}

type update struct {
	config Config
	peers  []*Peer
}

func (t *Transport) Prepare(config Config) []*Peer {
	current := t.peers.Load()
	peers := make([]*Peer, len(config.Peers))
	for i := range config.Peers {
		info := &config.Peers[i]
		p := current.byNode[info.Key]
		if p == nil {
			p = &Peer{transport: t, node: info.Key}
			p.configure(info, config.RelayClientDisabled)
		}
		peers[i] = p
	}
	t.pending = &update{config: config, peers: peers}
	return peers
}

func (t *Transport) Abort() {
	t.pending = nil
}

func (t *Transport) Commit() {
	config, peers := t.pending.config, t.pending.peers
	t.pending = nil
	next := &peerIndex{
		byNode:             make(map[key.NodePublic]*Peer, len(peers)),
		byDisco:            make(map[key.DiscoPublic][]*Peer, len(peers)),
		disableRelayClient: config.RelayClientDisabled,
	}
	t.indexAccess.Lock()
	previous := t.peers.Load()
	for i, p := range peers {
		p.access.Lock()
		if previous.byNode[p.node] == p {
			p.configure(&config.Peers[i], config.RelayClientDisabled)
		}
		next.byNode[p.node] = p
		if p.config.RelayTarget {
			next.relayTargets = append(next.relayTargets, p)
		}
		if !p.disco.IsZero() {
			next.byDisco[p.disco] = append(next.byDisco[p.disco], p)
		}
		p.access.Unlock()
	}
	t.peers.Store(next)
	t.indexAccess.Unlock()
	for node, p := range previous.byNode {
		if next.byNode[node] == nil {
			p.access.Lock()
			p.replaceDisco(key.DiscoPublic{})
			p.target.Store(nil)
			p.access.Unlock()
		}
	}
	if t.relay != nil {
		t.relay.setDisabled(config.RelayServerDisabled)
	}
	t.network.update(config.DERPMap, config.UPnPDisabled)
}

func (p *Peer) configure(info *peer.Config, disableRelay bool) {
	changed := p.config == nil || !slices.Equal(p.config.Endpoints, info.Endpoints)
	if changed {
		p.transport.env.Logger.Trace("peer ", info, " endpoints: [", strings.Join(common.Map(info.Endpoints, netip.AddrPort.String), " "), "]")
	}
	if p.config == nil || p.config.DiscoKey != info.DiscoKey || p.config.WireGuardOnly != info.WireGuardOnly {
		if p.best.address.IsValid() {
			p.transport.env.Logger.Debug("peer ", info, " lost path ", p.best.path, ": discovery configuration changed")
		}
		p.replaceDisco(info.DiscoKey)
	} else if changed {
		p.lastDiscovery = time.Time{}
		p.probeFailed = false
		if best := p.best; best.vni == 0 && slices.Contains(p.config.Endpoints, best.address) && !slices.Contains(info.Endpoints, best.address) {
			p.transport.env.Logger.Debug("peer ", info, " lost path ", best.path, ": endpoint removed")
			p.best = route{}
		}
	}
	if disableRelay {
		p.relay = relayClient{}
		if p.best.vni != 0 {
			p.transport.env.Logger.Debug("peer ", info, " lost path ", p.best.path, ": peer relay disabled")
			p.best = route{}
		}
	}
	p.config = info
	p.publishTarget()
}

func (p *Peer) replaceDisco(disco key.DiscoPublic) {
	p.pathState = pathState{}
	p.disco = key.DiscoPublic{}
	p.shared = key.Shared{}
	if disco.IsZero() {
		return
	}
	shared, err := p.transport.privateKey.Shared(disco)
	if err == nil {
		p.disco = disco
		p.shared = shared
	}
}

func (p *Peer) SetDiscoKey(disco key.DiscoPublic) {
	t := p.transport
	t.indexAccess.Lock()
	defer t.indexAccess.Unlock()
	p.access.Lock()
	defer p.access.Unlock()
	if disco == p.disco {
		return
	}
	previous := p.disco
	p.replaceDisco(disco)
	p.publishTarget()
	current := t.peers.Load()
	if current.byNode[p.node] != p {
		return
	}
	next := *current
	next.byDisco = maps.Clone(current.byDisco)
	if !previous.IsZero() {
		owners := slices.DeleteFunc(slices.Clone(next.byDisco[previous]), func(owner *Peer) bool { return owner == p })
		if len(owners) == 0 {
			delete(next.byDisco, previous)
		} else {
			next.byDisco[previous] = owners
		}
	}
	if !p.disco.IsZero() {
		next.byDisco[p.disco] = append(slices.Clip(next.byDisco[p.disco]), p)
	}
	t.peers.Store(&next)
}

func (p *Peer) Reset() {
	p.access.Lock()
	p.pathState = pathState{}
	p.publishTarget()
	p.access.Unlock()
}

func (p *Peer) confirm(candidate route) {
	best := p.best
	if best.fresh(candidate.confirmed) && candidate.path != best.path {
		if (candidate.vni != 0) != (best.vni != 0) {
			if candidate.vni != 0 {
				return
			}
		} else if candidate.cost(ipv4PathPenalty) >= best.cost(ipv4PathPenalty) {
			return
		}
	}
	if p.derpRegion != 0 || candidate.path != best.path {
		p.derpRegion, p.derpReverse = 0, false
		if candidate.vni == 0 {
			p.transport.env.Logger.Debug("peer ", p.config, " direct at ", candidate.address, " (", candidate.latency.Round(time.Microsecond), ")")
		} else {
			p.transport.env.Logger.Debug("peer ", p.config, " via peer relay ", candidate.address, " (", candidate.latency.Round(time.Microsecond), ")")
		}
	}
	p.probeFailed = false
	p.best = candidate
	p.publishTarget()
}

func (t *Transport) invalidate() {
	now := time.Now()
	for _, p := range t.peers.Load().byNode {
		p.access.Lock()
		clear(p.pending)
		p.probeFailed = false
		p.best.confirmed = time.Time{}
		p.roaming = path{}
		p.lastDiscovery = time.Time{}
		p.lastReverse = time.Time{}
		binding := p.relay.binding
		if binding != nil && (now.Before(binding.deadline) || p.best.vni != 0 && now.Sub(p.lastActive) < activeLifetime) {
			binding.restart(now)
		}
		p.publishTarget()
		p.access.Unlock()
	}
}

func (p *Peer) ping(destination path, result chan<- PingResult) discoMessage {
	p.transport.env.Logger.Trace("peer ", p.config, " Disco ping to ", destination)
	var tx [12]byte
	rand.Read(tx[:])
	if p.pending == nil {
		p.pending = make(map[[12]byte]probe)
	}
	p.pending[tx] = probe{target: destination, sent: time.Now(), result: result}
	payload := append([]byte{discoPing, 0}, tx[:]...)
	return p.message(destination, append(payload, p.transport.nodeKey[:]...))
}

func (t *Transport) maintain(ctx context.Context) {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			if t.active.Load() == nil {
				continue
			}
			for _, p := range t.peers.Load().byNode {
				t.sendDisco(p.maintain(now))
			}
		}
	}
}

func (p *Peer) maintain(now time.Time) []discoMessage {
	p.access.Lock()
	defer p.access.Unlock()
	for id, probe := range p.pending {
		if now.Sub(probe.sent) >= probeTimeout {
			delete(p.pending, id)
			p.transport.env.Logger.Trace("peer ", p.config, " Disco ping to ", probe.target, " timed out")
			if p.derpRegion != 0 && !p.probeFailed && probe.target.address.IsValid() {
				p.probeFailed = true
				p.transport.env.Logger.Debug("peer ", p.config, " still using DERP ", p.derpRegion, ": no response from ", probe.target)
			}
		}
	}
	var messages []discoMessage
	if binding := p.relay.binding; binding != nil && !p.best.fresh(now) && now.Before(binding.deadline) {
		messages = append(messages, p.bindRelay()...)
	}
	if now.Sub(p.lastActive) < activeLifetime && now.Sub(p.lastDiscovery) >= discoveryInterval {
		messages = append(messages, p.discover(now, nil)...)
	}
	return messages
}
