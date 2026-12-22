package tunnel

import (
	"encoding/binary"

	"github.com/sagernet/sing-tailscale/internal/peer"
	"github.com/sagernet/sing-tailscale/key"
	"github.com/sagernet/sing/common/buf"
)

func (t *Tunnel) DiscoAdvertisement(n *Network, p *peer.Config) func() *buf.Buffer {
	for _, prefix := range p.Addresses {
		target := prefix.Addr()
		source := n.localAddress(target)
		if !source.IsValid() {
			continue
		}
		if masked := masquerade(p, source); masked.IsValid() {
			source = masked
		}
		message := [33]byte{'a'}
		copy(message[1:], t.discoKey[:])
		return func() *buf.Buffer { return t.ipPacket(source, target, tsmp, message[:]) }
	}
	return nil
}

func (t *Tunnel) handleTSMP(peer *peerView, p *packet) {
	payload := p.transport
	if len(payload) == 0 {
		return
	}
	switch payload[0] {
	case 'p':
		if len(payload) >= 9 {
			response := [11]byte{'o'}
			copy(response[1:9], payload[1:9])
			binary.BigEndian.PutUint16(response[9:], uint16(t.peerAPIPort.Load()))
			t.replyTSMP(p, response[:])
		}
	case 'o':
		if len(payload) >= 9 {
			var peerAPIPort uint16
			if len(payload) >= 11 {
				peerAPIPort = binary.BigEndian.Uint16(payload[9:])
			}
			t.pings.complete(pingID{p.source.Addr(), PingTSMP, [8]byte(payload[1:9])}, peerAPIPort)
		}
	case 'a':
		if len(payload) >= 33 {
			peer.disco.SetDiscoKey(key.DiscoPublic(payload[1:33]))
		}
	}
}

func (t *Tunnel) reject(p *packet) {
	message := [7]byte{'!', p.protocol, 'A'}
	binary.BigEndian.PutUint16(message[3:], p.source.Port())
	binary.BigEndian.PutUint16(message[5:], p.destination.Port())
	t.replyTSMP(p, message[:])
}

func (t *Tunnel) replyTSMP(p *packet, message []byte) {
	reply := t.ipPacket(p.destination.Addr(), p.source.Addr(), tsmp, message)
	buf.ReleaseMulti(t.writer.WriteBuffers([]*buf.Buffer{reply}))
}
