package engine

import (
	"cmp"
	"context"
	"io"
	"net/netip"
	"sync"
	"sync/atomic"

	"github.com/sagernet/sing-tailscale/internal/policy"
	"github.com/sagernet/sing-tailscale/internal/transport"
	"github.com/sagernet/sing-tailscale/internal/tunnel"
	"github.com/sagernet/sing-tailscale/key"
	"github.com/sagernet/sing-tun"
	"github.com/sagernet/sing-wireguard"
	"github.com/sagernet/sing/common/buf"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
)

type Options struct {
	Transport        transport.Options
	WriteInbound     func([]*buf.Buffer) error
	NewOutboundQueue func(func([]*buf.Buffer)) *tun.OutboundQueue
}

type Config struct {
	Addresses       []netip.Prefix
	AdvertiseRoutes []netip.Prefix
	Policy          *policy.Policy
	Transport       transport.Config
}

type Session struct {
	writeInbound func([]*buf.Buffer) error
	headroom     int
	paths        *transport.Transport
	device       *wireguard.Device[*peerState]
	tunnel       *tunnel.Tunnel
	network      atomic.Pointer[tunnel.Network]
	access       sync.Mutex
	running      bool
}

type wireguardLogger struct {
	logger.Logger
}

func (l wireguardLogger) Debug(args ...any) {
	l.Trace(args...)
}

func (l wireguardLogger) Warn(args ...any) {
	l.Logger.Debug(args...)
}

func New(options Options) (*Session, error) {
	options.Transport.MTU = cmp.Or(options.Transport.MTU, tunnel.DefaultMTU)
	options.Transport.InboundHeadroom = cmp.Or(options.Transport.InboundHeadroom, tun.MaxReturnHeadroom)
	s := &Session{writeInbound: options.WriteInbound, headroom: options.Transport.InboundHeadroom}
	device, err := wireguard.NewDevice(wireguard.Options[*peerState]{
		Logger:        wireguardLogger{options.Transport.Logger},
		PrivateKey:    options.Transport.PrivateKey,
		MTU:           int(options.Transport.MTU),
		FrontHeadroom: transport.PacketFrontHeadroom - wireguard.HeaderSize,
		RearHeadroom:  transport.PacketRearHeadroom - wireguard.Tailroom,
		WriteInbound: func(peer *wireguard.Peer[*peerState], packets []*buf.Buffer) error {
			accepted := s.tunnel.Inbound(&peer.State().tunnel, packets, false)
			if len(accepted) == 0 {
				return nil
			}
			return s.writeInbound(accepted)
		},
		PrepareOutbound: func(peer *wireguard.Peer[*peerState], packet *buf.Buffer) wireguard.Verdict {
			exit := peer.State().exitStack.Load() && s.device.Lookup(tun.PacketDestination(packet.Bytes())) != peer
			return s.tunnel.Outbound(&peer.State().tunnel, packet, exit)
		},
		NewOutboundQueue: func(write func([]*buf.Buffer)) io.Closer {
			return options.NewOutboundQueue(write)
		},
		NewPeer: func(*wireguard.Peer[*peerState]) *peerState { return new(peerState) },
	})
	if err != nil {
		return nil, err
	}
	s.device = device
	s.paths = transport.New(options.Transport)
	s.tunnel = tunnel.New(device, options.Transport.DiscoKey.Public())
	return s, nil
}

func (s *Session) Resume() error {
	s.access.Lock()
	defer s.access.Unlock()
	if s.running {
		return nil
	}
	err := s.paths.Resume(s.device.Receive, s.Rebind)
	if err != nil {
		return err
	}
	s.device.Start()
	s.running = true
	return nil
}

func (s *Session) Suspend() {
	s.access.Lock()
	defer s.access.Unlock()
	if !s.running {
		return
	}
	s.running = false
	s.paths.Suspend()
	s.device.Suspend()
}

func (s *Session) Update(config Config) error {
	s.access.Lock()
	defer s.access.Unlock()
	network := &tunnel.Network{
		Addresses:       config.Addresses,
		AdvertiseRoutes: config.AdvertiseRoutes,
		Policy:          config.Policy,
	}
	paths := s.paths.Prepare(config.Transport)
	peers := make([]wireguard.PeerOptions, len(config.Transport.Peers))
	for i := range config.Transport.Peers {
		p := &config.Transport.Peers[i]
		peers[i] = wireguard.PeerOptions{
			PublicKey:    p.Key,
			PreSharedKey: p.PresharedKey,
			AllowedIPs:   p.AllowedIPs,
			Endpoint:     paths[i],
			Hybrid:       p.Hybrid,
		}
		if p.AdvertiseDiscoKey {
			peers[i].OnSession = s.tunnel.DiscoAdvertisement(network, p)
		}
	}
	err := s.device.SetPeers(peers, func(index int, entry *wireguard.Peer[*peerState]) {
		state := entry.State()
		state.path = paths[index]
		state.tunnel.Configure(network, &config.Transport.Peers[index], state.path)
	})
	if err != nil {
		s.paths.Abort()
		return err
	}
	s.network.Store(network)
	s.paths.Commit()
	return nil
}

func (s *Session) SetPeerAPIPort(port uint16) {
	s.tunnel.SetPeerAPIPort(port)
}

func (s *Session) RestartPeer(node key.NodePublic) {
	s.access.Lock()
	defer s.access.Unlock()
	entry := s.device.Peer(node)
	entry.State().path.Reset()
	entry.Restart()
}

func (s *Session) Rebind(ctx context.Context) error {
	s.access.Lock()
	defer s.access.Unlock()
	if !s.running || ctx.Err() != nil {
		return nil
	}
	if err := s.paths.Rebind(); err != nil {
		return err
	}
	s.device.Refresh()
	return nil
}

func (s *Session) Close() error {
	s.access.Lock()
	defer s.access.Unlock()
	if s.running {
		s.running = false
		s.paths.Suspend()
	}
	return s.device.Close()
}

func (s *Session) Discover(node key.NodePublic) {
	s.paths.Discover(node)
}

func (s *Session) SendDERP(region int, node key.NodePublic, packet []byte) error {
	return s.paths.SendDERP(region, node, packet)
}

func (s *Session) Ping(ctx context.Context, node key.NodePublic) (transport.PingResult, error) {
	return s.paths.Ping(ctx, node)
}

func (s *Session) PingTunnel(ctx context.Context, target netip.Addr, kind tunnel.PingType) (tunnel.PingResult, error) {
	entry := s.lookup(target)
	if entry == nil {
		return tunnel.PingResult{}, E.New("no route to ", target)
	}
	return s.tunnel.Ping(ctx, &entry.State().tunnel, target, kind)
}
