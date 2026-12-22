package transport

import (
	"context"
	"encoding/binary"
	"net"
	"net/netip"
	"slices"
	"time"

	"github.com/sagernet/sing-tailscale/key"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/buf"
	E "github.com/sagernet/sing/common/exceptions"
)

const (
	discoMagic  = "TS💬"
	discoHeader = len(discoMagic) + 32

	discoPing           = 1
	discoPong           = 2
	discoCallMeMaybe    = 3
	discoBind           = 4
	discoChallenge      = 5
	discoAnswer         = 6
	discoCallMeMaybeVia = 7
	discoAllocate       = 8
	discoAllocated      = 9
)

func isDisco(packet []byte) bool {
	return len(packet) >= discoHeader+24+16+2 && string(packet[:len(discoMagic)]) == discoMagic
}

func sealDisco(public key.DiscoPublic, shared key.Shared, payload []byte, vni uint32, control bool) []byte {
	packet := make([]byte, 0, geneveSize+discoHeader+24+16+len(payload))
	if vni != 0 {
		packet = packet[:geneveSize]
		encodeGeneve(packet, vni, protocolDisco, control)
	}
	packet = append(packet, discoMagic...)
	packet = append(packet, public[:]...)
	return append(packet, shared.Seal(payload)...)
}

func appendAddress(packet []byte, address netip.AddrPort) []byte {
	ip := address.Addr().As16()
	packet = append(packet, ip[:]...)
	return binary.BigEndian.AppendUint16(packet, address.Port())
}

func parseAddresses(data []byte) []netip.AddrPort {
	var addresses []netip.AddrPort
	for len(data) >= 18 {
		ip := netip.AddrFrom16([16]byte(data)).Unmap()
		port := binary.BigEndian.Uint16(data[16:])
		if port != 0 && (ip.IsGlobalUnicast() || ip.IsLoopback()) {
			addresses = append(addresses, netip.AddrPortFrom(ip, port))
		}
		data = data[18:]
	}
	return addresses
}

type discoMessage struct {
	node        key.NodePublic
	shared      key.Shared
	destination path
	payload     []byte
	control     bool
}

func (p *Peer) message(destination path, payload []byte) discoMessage {
	return discoMessage{node: p.node, shared: p.shared, destination: destination, payload: payload}
}

func (t *Transport) sendDisco(messages []discoMessage) {
	for _, message := range messages {
		dst := message.destination
		packet := sealDisco(t.publicKey, message.shared, message.payload, dst.vni, message.control)
		var err error
		if !dst.address.IsValid() {
			err = t.derp.Send(dst.region, message.node, packet)
		} else if active := t.active.Load(); active != nil {
			err = active.sockets.send([]*buf.Buffer{buf.As(packet)}, dst.address)
		}
		if err != nil {
			t.env.Logger.Trace("send Disco to ", dst, ": ", err)
		}
	}
}

type PingResult struct {
	Latency      time.Duration
	Endpoint     netip.AddrPort
	VNI          uint32
	DERPRegionID int
}

func (t *Transport) Ping(ctx context.Context, node key.NodePublic) (PingResult, error) {
	active := t.active.Load()
	if active == nil {
		return PingResult{}, net.ErrClosed
	}
	result := make(chan PingResult, 1)
	if !t.discover(node, result) {
		return PingResult{}, E.New("peer does not support discovery")
	}
	select {
	case pong := <-result:
		return pong, nil
	case <-ctx.Done():
		return PingResult{}, ctx.Err()
	case <-active.ctx.Done():
		return PingResult{}, net.ErrClosed
	case <-time.After(probeTimeout):
		return PingResult{}, context.DeadlineExceeded
	}
}

func (t *Transport) Discover(node key.NodePublic) {
	t.discover(node, nil)
}

func (t *Transport) discover(node key.NodePublic, result chan<- PingResult) bool {
	p := t.peers.Load().byNode[node]
	if p == nil {
		return false
	}
	p.access.Lock()
	messages := p.discover(time.Now(), result)
	p.access.Unlock()
	t.sendDisco(messages)
	return len(messages) != 0
}

func (p *Peer) discover(now time.Time, result chan<- PingResult) []discoMessage {
	if p.disco.IsZero() {
		return nil
	}
	previous := p.lastDiscovery
	p.lastDiscovery = now
	fresh := p.best.fresh(now)
	var messages []discoMessage
	if fresh {
		messages = append(messages, p.ping(p.best.path, result))
		if p.best.vni == 0 {
			return messages
		}
	}
	p.transport.env.Logger.Trace("peer ", p.config, " probing ", len(p.config.Endpoints), " direct endpoints, home DERP ", p.config.HomeDERP)
	for _, address := range p.config.Endpoints {
		messages = append(messages, p.ping(path{address: address}, result))
	}
	if p.best.address.IsValid() && p.best.vni == 0 && !slices.Contains(p.config.Endpoints, p.best.address) {
		messages = append(messages, p.ping(p.best.path, result))
	}
	derpPath := path{region: p.config.HomeDERP}
	if result != nil && !fresh {
		messages = append(messages, p.ping(derpPath, result))
	}
	payload := []byte{discoCallMeMaybe, 0}
	for _, address := range p.transport.network.local.Load().Endpoints {
		payload = appendAddress(payload, address)
	}
	messages = append(messages, p.message(derpPath, payload))
	if !fresh && (len(p.config.Endpoints) == 0 || now.Sub(previous) < activeLifetime) {
		messages = append(messages, p.requestRelay(now)...)
	}
	return messages
}

func (t *Transport) receiveDisco(source path, node key.NodePublic, packet []byte) {
	index := t.peers.Load()
	if source.vni != 0 && index.disableRelayClient {
		return
	}
	disco := key.DiscoPublic(packet[len(discoMagic):])
	owners := index.byDisco[disco]
	if len(owners) == 0 {
		return
	}
	first := owners[0]
	first.access.Lock()
	if first.disco != disco {
		first.access.Unlock()
		return
	}
	shared := first.shared
	first.access.Unlock()
	payload, ok := shared.Open(packet[discoHeader:])
	if !ok || len(payload) < 2 {
		return
	}
	data := payload[2:]
	now := time.Now()
	if payload[0] == discoPong {
		if len(data) < 30 {
			return
		}
		tx := [12]byte(data)
		for _, p := range owners {
			if (node.IsZero() || node == p.node) && p.receivePong(source, disco, tx, now) {
				return
			}
		}
		return
	}
	if node.IsZero() && payload[0] == discoPing {
		if len(data) >= 44 {
			node = key.NodePublic(data[12:])
		}
		if node.IsZero() && len(owners) == 1 {
			node = first.node
		}
	}
	p := index.byNode[node]
	if p == nil {
		return
	}
	p.access.Lock()
	if p.disco != disco {
		p.access.Unlock()
		return
	}
	var messages []discoMessage
	switch {
	case payload[0] == discoPing && len(data) >= 12:
		t.env.Logger.Trace("peer ", p.config, " Disco ping from ", source)
		observed := source.address
		if source.region != 0 {
			observed = netip.AddrPortFrom(netip.AddrFrom4([4]byte{127, 3, 3, 40}), uint16(source.region))
		}
		pong := append([]byte{discoPong, 0}, data[:12]...)
		messages = append(messages, p.message(source, appendAddress(pong, observed)))
		if source.address.IsValid() && (!p.best.fresh(now) || p.best.path != source) && now.Sub(p.lastReverse) >= time.Second {
			p.lastReverse = now
			messages = append(messages, p.ping(source, nil))
		}
	case source.region != 0 && payload[1] == 0:
		if payload[0] == discoCallMeMaybe {
			addresses := common.Uniq(append(parseAddresses(data), p.config.Endpoints...))
			t.env.Logger.Trace("peer ", p.config, " Disco CallMeMaybe via ", source, ", probing ", len(addresses), " endpoints")
			for _, address := range addresses {
				messages = append(messages, p.ping(path{address: address}, nil))
			}
		} else {
			p.access.Unlock()
			t.sendDisco(t.handleRelayMessage(p, source, disco, payload[0], data, now))
			return
		}
	}
	p.access.Unlock()
	t.sendDisco(messages)
}

func (p *Peer) receivePong(source path, disco key.DiscoPublic, tx [12]byte, now time.Time) bool {
	p.access.Lock()
	defer p.access.Unlock()
	probe, found := p.pending[tx]
	if !found || p.disco != disco || probe.target.address != source.address || probe.target.vni != source.vni {
		return false
	}
	delete(p.pending, tx)
	latency := now.Sub(probe.sent)
	p.transport.env.Logger.Trace("peer ", p.config, " Disco pong from ", source, " in ", latency.Round(time.Microsecond))
	if source.address.IsValid() {
		p.confirm(route{path: source, confirmed: now, latency: latency})
	}
	if probe.result != nil {
		result := PingResult{Latency: latency, DERPRegionID: source.region, Endpoint: source.address, VNI: source.vni}
		select {
		case probe.result <- result:
		default:
		}
	}
	return true
}
