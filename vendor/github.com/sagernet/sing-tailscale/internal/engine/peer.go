package engine

import (
	"net/netip"
	"sync/atomic"

	"github.com/sagernet/sing-tailscale/internal/transport"
	"github.com/sagernet/sing-tailscale/internal/tunnel"
	"github.com/sagernet/sing-tailscale/key"
	"github.com/sagernet/sing-tun"
	"github.com/sagernet/sing-tun/gtcpip/header"
	"github.com/sagernet/sing-wireguard"
	"github.com/sagernet/sing/common/buf"
)

type peerState struct {
	path      *transport.Peer
	tunnel    tunnel.Peer
	exitStack atomic.Bool
}

func (s *Session) isLocalAddress(destination netip.Addr) bool {
	network := s.network.Load()
	return network != nil && network.IsLocalAddress(destination)
}

func (s *Session) lookup(destination netip.Addr) *wireguard.Peer[*peerState] {
	if s.isLocalAddress(destination) {
		return nil
	}
	return s.device.Lookup(destination)
}

func (s *Session) OutboundQueue(destination netip.Addr) *tun.OutboundQueue {
	if s.isLocalAddress(destination) {
		return nil
	}
	outboundQueue, _ := s.device.OutboundQueue(destination).(*tun.OutboundQueue)
	return outboundQueue
}

func (s *Session) WriteBuffers(packets []*buf.Buffer) {
	s.replyUnmatched(s.device.WriteBuffers(packets))
}

func (s *Session) WritePackets(packets [][]byte) {
	s.replyUnmatched(s.device.WritePackets(packets))
}

func (s *Session) replyUnmatched(unmatched []*buf.Buffer) {
	if len(unmatched) == 0 {
		return
	}
	defer buf.ReleaseMulti(unmatched)
	network := s.network.Load()
	if network == nil {
		return
	}
	var replies []*buf.Buffer
	for _, buffer := range unmatched {
		packet := buffer.Bytes()
		source := network.LocalAddress(header.IPVersion(packet) == header.IPv6Version)
		reply, ok := tun.BuildICMPError(packet, tun.ICMPErrorNoRoute, source, 0, s.headroom)
		if !ok {
			continue
		}
		replyBuffer := buf.As(reply)
		replyBuffer.Advance(s.headroom)
		replies = append(replies, replyBuffer)
	}
	if len(replies) != 0 {
		s.writeInbound(replies)
	}
}

func (s *Session) Stats(node key.NodePublic) tunnel.Stats {
	entry := s.device.Peer(node)
	if entry == nil {
		return tunnel.Stats{}
	}
	return entry.State().tunnel.Stats(entry.Active())
}
