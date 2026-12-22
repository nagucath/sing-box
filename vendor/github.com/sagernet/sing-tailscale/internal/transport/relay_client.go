package transport

import (
	"encoding/binary"
	"slices"
	"time"

	"github.com/sagernet/sing-tailscale/internal/peer"
	"github.com/sagernet/sing-tailscale/key"
)

type relayClient struct {
	allocator  key.NodePublic
	requested  time.Time
	generation uint32
	binding    *relayBinding
}

type relayBinding struct {
	relayEndpoint
	generation uint32
	shared     key.Shared
	deadline   time.Time
	answer     discoMessage
}

type relayTarget struct {
	config *peer.Config
	shared key.Shared
	best   route
}

func (p *Peer) publishTarget() {
	if !p.config.RelayTarget || p.disco.IsZero() {
		p.target.Store(nil)
		return
	}
	p.target.Store(&relayTarget{config: p.config, shared: p.shared, best: p.best})
}

func (p *Peer) requestRelay(now time.Time) []discoMessage {
	if now.Sub(p.relay.requested) < 10*time.Second || p.relay.binding != nil && now.Before(p.relay.binding.deadline) {
		return nil
	}
	index := p.transport.peers.Load()
	if index.disableRelayClient {
		return nil
	}
	var server *relayTarget
	for _, peer := range index.relayTargets {
		candidate := peer.target.Load()
		if candidate == nil || peer == p {
			continue
		}
		if server == nil || candidate.best.fresh(now) && (!server.best.fresh(now) || candidate.best.latency < server.best.latency) {
			server = candidate
		}
	}
	if server == nil {
		return nil
	}
	p.transport.env.Logger.Trace("peer ", p.config, " requesting relay from ", server.config)
	p.relay = relayClient{allocator: server.config.Key, requested: now, generation: newGeneration()}
	payload := append([]byte{discoAllocate, 0}, p.transport.publicKey[:]...)
	payload = append(payload, p.disco[:]...)
	payload = binary.BigEndian.AppendUint32(payload, p.relay.generation)
	return []discoMessage{{node: server.config.Key, shared: server.shared, destination: path{region: server.config.HomeDERP}, payload: payload}}
}

func (t *Transport) handleRelayMessage(sender *Peer, source path, disco key.DiscoPublic, typ byte, data []byte, now time.Time) []discoMessage {
	if typ == discoAllocate {
		sender.access.Lock()
		defer sender.access.Unlock()
		if t.relay == nil || !sender.config.Relay || sender.disco != disco || len(data) < 68 {
			return nil
		}
		clients := [2]key.DiscoPublic{key.DiscoPublic(data), key.DiscoPublic(data[32:])}
		if !slices.Contains(clients[:], disco) || clients[0] == clients[1] {
			return nil
		}
		endpoint, ok := t.relay.allocate(clients, now)
		if !ok {
			t.env.Logger.Trace("peer ", sender.config, " relay allocation unavailable")
			return nil
		}
		t.env.Logger.Trace("peer ", sender.config, " allocated relay VNI ", endpoint.vni)
		reply := append([]byte{discoAllocated, 0}, data[64:68]...)
		return []discoMessage{sender.message(source, endpoint.appendTo(reply))}
	}
	index := t.peers.Load()
	if index.disableRelayClient {
		return nil
	}
	var generation uint32
	switch typ {
	case discoAllocated:
		if len(data) < 4 || sender.target.Load() == nil {
			return nil
		}
		generation = binary.BigEndian.Uint32(data)
		data = data[4:]
	case discoCallMeMaybeVia:
	default:
		return nil
	}
	endpoint, ok := parseRelayEndpoint(data)
	if !ok {
		return nil
	}
	remote := endpoint.remote(t.publicKey)
	if typ == discoAllocated {
		for _, p := range index.byDisco[remote] {
			p.access.Lock()
			if p.disco == remote && p.relay.allocator == sender.node && p.relay.generation == generation {
				messages := p.useRelay(endpoint, data, now)
				p.access.Unlock()
				return messages
			}
			p.access.Unlock()
		}
		return nil
	}
	sender.access.Lock()
	defer sender.access.Unlock()
	if sender.disco != remote || remote != disco {
		return nil
	}
	return sender.useRelay(endpoint, nil, now)
}

func (p *Peer) useRelay(endpoint relayEndpoint, announcement []byte, now time.Time) []discoMessage {
	if p.best.fresh(now) && p.best.vni == 0 {
		return nil
	}
	var messages []discoMessage
	if announcement != nil {
		via := append([]byte{discoCallMeMaybeVia, 0}, announcement...)
		messages = append(messages, p.message(path{region: p.config.HomeDERP}, via))
	}
	current := p.relay.binding
	if current != nil && current.server == endpoint.server && current.serial >= endpoint.serial && now.Before(current.deadline) {
		return messages
	}
	shared, err := p.transport.privateKey.Shared(endpoint.server)
	if err != nil {
		return nil
	}
	p.relay.binding = &relayBinding{relayEndpoint: endpoint, shared: shared}
	p.relay.binding.restart(now)
	p.transport.env.Logger.Trace("peer ", p.config, " binding relay VNI ", endpoint.vni, " at ", len(endpoint.addresses), " endpoints")
	return append(messages, p.bindRelay()...)
}

func (b *relayBinding) restart(now time.Time) {
	b.generation = newGeneration()
	b.deadline = now.Add(min(b.bindLifetime, 30*time.Second))
	b.answer = discoMessage{}
}

func (p *Peer) bindRelay() []discoMessage {
	b := p.relay.binding
	if b.answer.payload != nil {
		return []discoMessage{b.answer, p.ping(b.answer.destination, nil)}
	}
	payload := make([]byte, 74)
	payload[0] = discoBind
	binary.BigEndian.PutUint32(payload[2:], b.vni)
	binary.BigEndian.PutUint32(payload[6:], b.generation)
	copy(payload[10:], p.disco[:])
	messages := make([]discoMessage, 0, len(b.addresses))
	for _, address := range b.addresses {
		messages = append(messages, discoMessage{
			shared:      b.shared,
			destination: path{address: address, vni: b.vni},
			payload:     payload,
			control:     true,
		})
	}
	return messages
}

func (t *Transport) receiveRelayControl(source path, packet []byte) {
	server := key.DiscoPublic(packet[len(discoMagic):])
	for _, p := range t.peers.Load().byNode {
		p.access.Lock()
		binding := p.relay.binding
		if binding == nil || binding.server != server || binding.vni != source.vni || !slices.Contains(binding.addresses, source.address) || time.Now().After(binding.deadline) {
			p.access.Unlock()
			continue
		}
		payload, ok := binding.shared.Open(packet[discoHeader:])
		if !ok || len(payload) < 74 || payload[0] != discoChallenge || binary.BigEndian.Uint32(payload[2:]) != source.vni || binary.BigEndian.Uint32(payload[6:]) != binding.generation || key.DiscoPublic(payload[10:]) != p.disco {
			p.access.Unlock()
			return
		}
		payload[0] = discoAnswer
		t.env.Logger.Trace("peer ", p.config, " answering relay challenge from ", source)
		binding.answer = discoMessage{shared: binding.shared, destination: source, payload: payload, control: true}
		messages := p.bindRelay()
		p.access.Unlock()
		t.sendDisco(messages)
		return
	}
}
