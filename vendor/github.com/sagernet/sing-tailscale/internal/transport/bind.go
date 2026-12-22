package transport

import (
	"context"
	"time"

	"github.com/sagernet/sing-wireguard/udp"
	E "github.com/sagernet/sing/common/exceptions"
)

const detourRetryInterval = 5 * time.Second

type binding struct {
	ctx     context.Context
	cancel  context.CancelFunc
	sockets sockets
	local   localNetwork
	created time.Time
}

func (t *Transport) Rebind() error {
	t.unbind()
	local := readLocalNetwork(t.env.InterfaceFinder)
	mtu := max(t.mtu, min(local.mtu, maxDiscoProbeSize))
	ctx, cancel := context.WithCancel(t.ctx)
	if t.relay != nil {
		if err := t.relay.resume(ctx, t, mtu); err != nil {
			cancel()
			return E.Cause(err, "listen for peer relay")
		}
	}
	sockets, err := t.env.listenPair(ctx, t.listenPort, t.port, mtu, t.headroom)
	switch {
	case err == nil && t.env.UDPDetour != nil:
		t.env.Logger.Debug("using UDP detour for peer traffic")
	case err == nil:
		t.port = sockets.port()
		t.env.Logger.Debug("listening for peer traffic on UDP port ", t.port, " (IPv4=", sockets[0] != nil, ", IPv6=", sockets[1] != nil, ")")
	case t.env.UDPDetour != nil:
		t.env.Logger.Debug(E.Cause(err, "open UDP detour for peer traffic"))
		t.rebindAfter(ctx, detourRetryInterval)
	default:
		cancel()
		if t.relay != nil {
			t.relay.suspend()
		}
		return E.Cause(err, "listen for peer traffic")
	}
	local.endpoints = sockets.endpoints(local.addresses)
	active := &binding{
		ctx:     ctx,
		cancel:  cancel,
		sockets: sockets,
		local:   local,
		created: time.Now(),
	}
	t.invalidate()
	t.active.Store(active)
	t.network.rebind(active)
	for _, socket := range sockets {
		if socket != nil {
			socket.StartReaders(&t.wait, func(socket *udp.Socket) { t.readUDP(active, socket, mtu) })
		}
	}
	return nil
}

func (t *Transport) rebindAfter(ctx context.Context, delay time.Duration) {
	rebind := t.rebind
	go func() {
		select {
		case <-ctx.Done():
			return
		case <-time.After(delay):
		}
		if err := rebind(ctx); err != nil {
			t.env.Logger.Warn(E.Cause(err, "rebind peer sockets"))
		}
	}()
}

func (t *Transport) unbind() {
	if active := t.active.Swap(nil); active != nil {
		active.cancel()
		active.sockets.close()
		if t.relay != nil {
			t.relay.suspend()
		}
	}
}
