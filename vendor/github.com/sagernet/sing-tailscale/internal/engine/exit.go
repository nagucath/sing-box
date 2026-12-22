package engine

import (
	"sync/atomic"

	"github.com/sagernet/sing-tailscale/key"
	"github.com/sagernet/sing-wireguard"
	"github.com/sagernet/sing/common/buf"
	E "github.com/sagernet/sing/common/exceptions"
)

type ExitLink struct {
	peer atomic.Pointer[wireguard.Peer[*peerState]]
}

func (l *ExitLink) Attach(session *Session, node key.NodePublic, receive func([]*buf.Buffer) error) error {
	peer := session.device.Peer(node)
	if peer == nil {
		return E.New("exit node unavailable")
	}
	if l.peer.Load() == peer {
		return nil
	}
	l.Detach()
	peer.State().exitStack.Store(true)
	peer.SetUnmatchedReceiver(func(packets []*buf.Buffer) error {
		accepted := session.tunnel.Inbound(&peer.State().tunnel, packets, true)
		if len(accepted) == 0 {
			return nil
		}
		return receive(accepted)
	})
	l.peer.Store(peer)
	return nil
}

func (l *ExitLink) Detach() {
	if peer := l.peer.Swap(nil); peer != nil {
		peer.SetUnmatchedReceiver(nil)
		peer.State().exitStack.Store(false)
	}
}

func (l *ExitLink) WriteBuffers(packets []*buf.Buffer) {
	peer := l.peer.Load()
	if peer == nil {
		buf.ReleaseMulti(packets)
		return
	}
	buf.ReleaseMulti(peer.WriteBuffers(packets))
}
