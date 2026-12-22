package transport

import (
	"net"
	"net/netip"
	"time"

	"github.com/sagernet/sing-tailscale/derp"
	"github.com/sagernet/sing-tailscale/key"
	"github.com/sagernet/sing-wireguard"
	"github.com/sagernet/sing/common/buf"
)

type udpSource struct {
	binding *binding
	path    path
}

func (s *udpSource) Identity() []byte {
	address := s.path.address
	identity, _ := netip.AddrPortFrom(address.Addr().WithZone(""), address.Port()).MarshalBinary()
	return identity
}

func (s *udpSource) Reply(packet *buf.Buffer) error {
	return s.binding.sendUDP(s.path, []*buf.Buffer{packet})
}

type derpSource struct {
	client *derp.Client
	region int
	node   key.NodePublic
}

func (s *derpSource) Identity() []byte {
	return s.node[:]
}

func (s *derpSource) Reply(packet *buf.Buffer) error {
	return s.client.Reply(s.region, s.node, packet)
}

func (p *Peer) FrontHeadroom() int {
	return PacketFrontHeadroom - wireguard.HeaderSize
}

func (p *Peer) Authenticated(remote wireguard.Source) {
	s, direct := remote.(*udpSource)
	if !direct {
		return
	}
	p.access.Lock()
	if p.config.WireGuardOnly && s.binding == p.transport.active.Load() && p.roaming != s.path {
		p.roaming = s.path
		p.transport.env.Logger.Debug("peer ", p.config, " direct at ", s.path.address)
	}
	p.access.Unlock()
}

func (p *Peer) SendInitiation(packet *buf.Buffer) error {
	return p.Send([]*buf.Buffer{packet})
}

func (p *Peer) Send(packets []*buf.Buffer) error {
	t := p.transport
	active := t.active.Load()
	now := time.Now()
	p.access.Lock()
	candidates := p.config.Endpoints
	if p.config.WireGuardOnly {
		roaming := p.roaming
		p.access.Unlock()
		if active == nil {
			buf.ReleaseMulti(packets)
			return net.ErrClosed
		}
		if roaming.address.IsValid() {
			return active.sendUDP(roaming, packets)
		}
		return active.sockets.send(packets, candidates...)
	}
	p.lastActive = now
	home := p.config.HomeDERP
	direct := p.best
	previousDERP, previousReverse := p.derpRegion, p.derpReverse
	var messages []discoMessage
	if active != nil && !direct.fresh(now) && now.Sub(p.lastDiscovery) >= discoveryInterval {
		messages = p.discover(now, nil)
	}
	p.access.Unlock()
	t.sendDisco(messages)
	if active != nil {
		if direct.fresh(now) {
			err := active.sendUDP(direct.path, packets)
			if err != nil {
				p.access.Lock()
				if p.best == direct {
					t.env.Logger.Debug("peer ", p.config, " lost path ", direct.path, ": ", err)
					p.best = route{}
					p.publishTarget()
				}
				p.access.Unlock()
			}
			return err
		}
		if len(candidates) != 0 && (home == 0 || !t.derp.Routable(home, p.node)) {
			return active.sockets.send(packets, candidates...)
		}
	}
	region, reverse, err := t.derp.WritePackets(home, p.node, packets)
	if err == nil && active != nil && (region != previousDERP || reverse != previousReverse) {
		p.access.Lock()
		if p.best == direct && p.derpRegion == previousDERP && p.derpReverse == previousReverse {
			p.selectDERP(region, reverse)
		}
		p.access.Unlock()
	}
	return err
}

func (p *Peer) selectDERP(region int, reverse bool) {
	route := "home region"
	if reverse {
		route = "reverse route"
	}
	var reason string
	switch {
	case p.derpRegion != 0:
		reason = "route changed"
	case p.best.address.IsValid() && p.best.confirmed.IsZero():
		reason = "network changed"
	case p.best.address.IsValid():
		reason = "path expired"
	case p.disco.IsZero():
		reason = "discovery unavailable"
	case len(p.config.Endpoints) == 0:
		reason = "no direct endpoints"
	default:
		reason = "waiting for direct path"
	}
	p.derpRegion, p.derpReverse = region, reverse
	p.transport.env.Logger.Debug("peer ", p.config, " selected DERP ", region, " (", route, "): ", reason)
}

func (s *binding) sendUDP(destination path, packets []*buf.Buffer) error {
	if destination.vni != 0 {
		for _, packet := range packets {
			encodeGeneve(packet.ExtendHeader(geneveSize), destination.vni, protocolWireGuard, false)
		}
	}
	return s.sockets.send(packets, destination.address)
}
