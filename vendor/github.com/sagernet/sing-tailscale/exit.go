package tailscale

import (
	"context"
	"io"
	"net"
	"net/netip"
	"slices"

	"github.com/sagernet/sing-tailscale/control"
	"github.com/sagernet/sing-tailscale/internal/engine"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

type ExitNodeStack interface {
	N.Dialer
	io.Closer
	WriteInboundBuffers([]*buf.Buffer) error
	UpdateAddresses([]netip.Prefix) error
}

type exitStack struct {
	ExitNodeStack
	link engine.ExitLink
}

type exitNodeDialer struct {
	client   *Client
	name     string
	stableID string
}

func (c *Client) NewExitNodeDialer(name string) N.Dialer {
	return &exitNodeDialer{client: c, name: name}
}

func (d *exitNodeDialer) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	if IsMagicDNS(destination.AddrPort()) {
		return d.client.DialMagicDNS(network)
	}
	dialer, err := d.dialer(ctx, destination.Addr)
	if err != nil {
		return nil, err
	}
	return dialer.DialContext(ctx, network, destination)
}

func (d *exitNodeDialer) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	if IsMagicDNS(destination.AddrPort()) {
		conn, err := d.client.DialMagicDNS(N.NetworkUDP)
		if err != nil {
			return nil, err
		}
		return bufio.NewUnbindPacketConnWithAddr(conn, destination), nil
	}
	dialer, err := d.dialer(ctx, destination.Addr)
	if err != nil {
		return nil, err
	}
	return dialer.ListenPacket(ctx, destination)
}

func (d *exitNodeDialer) dialer(ctx context.Context, destination netip.Addr) (N.Dialer, error) {
	var dialer N.Dialer
	err := d.client.change(ctx, func(n *node) error {
		var err error
		dialer, err = d.resolve(n, destination.Unmap())
		return err
	})
	if err != nil {
		return nil, err
	}
	return dialer, nil
}

func (d *exitNodeDialer) resolve(n *node, destination netip.Addr) (N.Dialer, error) {
	if n.state != StateRunning || n.view.Network == nil {
		return nil, ErrNotReady
	}
	if destination.IsValid() {
		if _, prefix := n.view.Route(destination); prefix.Bits() > 0 {
			return n.runtime.PeerDialer, nil
		}
	}
	if d.stableID == "" {
		peer, problem := n.view.findExit(d.name)
		if peer == nil {
			return nil, E.New("exit node ", d.name, ": ", problem)
		}
		if peer.StableID == "" {
			return nil, E.New("exit node ", d.name, " has no stable ID")
		}
		d.stableID = peer.StableID
	}
	peer := n.view.peersByID[d.stableID]
	if peer == nil {
		return nil, E.New("exit node not found: ", d.name)
	}
	if !peer.ExitNodeOption() || peer.UnsignedPeerAPIOnly {
		return nil, E.New("peer is not an approved exit node: ", d.name)
	}
	if peer.Online == nil || !*peer.Online {
		return nil, E.New("exit node offline: ", d.name)
	}
	if destination.IsValid() && !slices.ContainsFunc(peer.AllowedIPs, func(prefix netip.Prefix) bool {
		return prefix.Bits() == 0 && prefix.Contains(destination)
	}) {
		return nil, E.New("exit node ", d.name, " has no default route for ", destination)
	}
	if peer == n.view.ExitNode {
		return n.runtime.PeerDialer, nil
	}
	return n.exitStackFor(peer)
}

func (n *node) exitStackFor(peer *control.Node) (ExitNodeStack, error) {
	if stack := n.exitStacks[peer.StableID]; stack != nil {
		return stack, nil
	}
	if n.runtime.NewExitNodeStack == nil {
		return nil, E.New("missing exit node stack factory")
	}
	stack := new(exitStack)
	device, err := n.runtime.NewExitNodeStack(n.device.Addresses, stack.link.WriteBuffers)
	if err != nil {
		return nil, E.Cause(err, "create stack for exit node ", peer.StableID)
	}
	stack.ExitNodeStack = device
	err = stack.link.Attach(n.session, peer.Key, device.WriteInboundBuffers)
	if err != nil {
		device.Close()
		return nil, err
	}
	if n.exitStacks == nil {
		n.exitStacks = make(map[string]*exitStack)
	}
	n.exitStacks[peer.StableID] = stack
	return stack, nil
}

func (n *node) pruneExitStacks(view *networkView) {
	for id, stack := range n.exitStacks {
		peer := view.peersByID[id]
		if peer == nil && view.Network != nil {
			for _, candidate := range view.Network.Peers {
				if candidate.Expired && candidate.StableID == id {
					peer = candidate
					break
				}
			}
		}
		if peer != nil && peer != view.ExitNode && peer.ExitNodeOption() && !peer.UnsignedPeerAPIOnly {
			previous := n.view.peersByID[id]
			if peer.Expired || previous != nil && peer.Key != previous.Key {
				stack.link.Detach()
			}
			continue
		}
		delete(n.exitStacks, id)
		stack.link.Detach()
		if err := stack.Close(); err != nil {
			n.runtime.Logger.Warn(E.Cause(err, "close stack for exit node ", id))
		}
	}
}
