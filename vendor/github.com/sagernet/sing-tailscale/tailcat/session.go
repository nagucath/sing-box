package tailcat

import (
	"context"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-tailscale/derp"
	"github.com/sagernet/sing-tailscale/internal/engine"
	"github.com/sagernet/sing-tailscale/internal/peer"
	"github.com/sagernet/sing-tailscale/internal/transport"
	"github.com/sagernet/sing-tailscale/internal/tunnel"
	"github.com/sagernet/sing-tailscale/key"
	"github.com/sagernet/sing-tailscale/tailcat/identity"
	"github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/control"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
	N "github.com/sagernet/sing/common/network"
)

const (
	meowPrefix = "meow"
	meowPing   = meowPrefix + "\x01"
	meowPong   = meowPrefix + "\x02"
)

var allIPv6 = netip.PrefixFrom(netip.IPv6Unspecified(), 0)

type Environment = transport.Environment

type StackOptions struct {
	Address            netip.Prefix
	MTU                uint32
	FrontHeadroom      int
	RearHeadroom       int
	RouteByDestination func(netip.Addr) *tun.OutboundQueue
	WriteOutbound      func([]*buf.Buffer)
}

type Stack interface {
	N.Dialer
	Start() error
	WriteInboundBuffers([]*buf.Buffer) error
	NewOutboundQueue(func([]*buf.Buffer)) *tun.OutboundQueue
	Close() error
}

type endpoint struct {
	ctx          context.Context
	environment  Environment
	newStack     func(StackOptions) (Stack, error)
	privateKey   key.NodePrivate
	presharedKey [32]byte
	address      netip.Addr
	derp         *derpSource
}

func newEndpoint(ctx context.Context, environment Environment, newStack func(StackOptions) (Stack, error), privateKey key.NodePrivate, presharedKey [32]byte, derpOptions DERPOptions, mode string) (endpoint, error) {
	switch {
	case newStack == nil:
		return endpoint{}, E.New("missing stack factory")
	case environment.InterfaceFinder == nil:
		return endpoint{}, E.New("missing interface finder")
	case environment.DERPDialer == nil:
		return endpoint{}, E.New("missing DERP dialer")
	}
	if environment.Logger == nil {
		environment.Logger = logger.NOP()
	}
	source, err := newDERPSource(derpOptions, mode, environment)
	if err != nil {
		return endpoint{}, err
	}
	return endpoint{
		ctx:          ctx,
		environment:  environment,
		newStack:     newStack,
		privateKey:   privateKey,
		presharedKey: presharedKey,
		address:      identity.Address(privateKey.Public()),
		derp:         source,
	}, nil
}

func (e *endpoint) Address() netip.Addr {
	return e.address
}

func (e *endpoint) PublicKey() key.NodePublic {
	return e.privateKey.Public()
}

func prefix(node key.NodePublic) netip.Prefix {
	return netip.PrefixFrom(identity.Address(node), 128)
}

func regionMap(region *derp.Region) *derp.Map {
	return &derp.Map{Regions: map[int]*derp.Region{region.RegionID: region}}
}

type registration interface {
	receive(source key.NodePublic, packet []byte) bool
	run(s *session)
}

type session struct {
	ctx       context.Context
	cancel    context.CancelFunc
	logger    logger.ContextLogger
	derp      *derpSource
	engine    *engine.Session
	stack     Stack
	access    sync.Mutex
	config    engine.Config
	wait      sync.WaitGroup
	refresh   chan struct{}
	rebind    chan struct{}
	suspended atomic.Bool
	unwatch   func()
}

func newSession(ctx context.Context, e *endpoint, appName string, discoKey key.DiscoPrivate, config engine.Config, handler registration) (*session, error) {
	region, err := e.derp.resolve(ctx)
	if err != nil {
		return nil, err
	}
	sessionCtx, cancel := context.WithCancel(e.ctx)
	s := &session{
		ctx:     sessionCtx,
		cancel:  cancel,
		logger:  e.environment.Logger,
		derp:    e.derp,
		refresh: make(chan struct{}, 1),
		rebind:  make(chan struct{}, 1),
	}
	s.engine, err = engine.New(engine.Options{
		Transport: transport.Options{
			Environment:     e.environment,
			Context:         sessionCtx,
			PrivateKey:      e.privateKey,
			DiscoKey:        discoKey,
			MTU:             tunnel.DefaultMTU,
			AppName:         appName,
			OnDERPPacket:    func(_ int, source key.NodePublic, packet []byte) bool { return handler.receive(source, packet) },
			OnNetworkChange: func(transport.NetworkInfo) { s.signal() },
		},
		WriteInbound:     func(packets []*buf.Buffer) error { return s.stack.WriteInboundBuffers(packets) },
		NewOutboundQueue: func(write func([]*buf.Buffer)) *tun.OutboundQueue { return s.stack.NewOutboundQueue(write) },
	})
	if err != nil {
		cancel()
		return nil, err
	}
	s.stack, err = e.newStack(StackOptions{
		Address:            netip.PrefixFrom(e.address, 128),
		MTU:                tunnel.DefaultMTU,
		FrontHeadroom:      transport.PacketFrontHeadroom,
		RearHeadroom:       transport.PacketRearHeadroom,
		RouteByDestination: s.engine.OutboundQueue,
		WriteOutbound:      s.engine.WriteBuffers,
	})
	if err != nil {
		cancel()
		return nil, E.Errors(E.Cause(err, "create stack"), s.engine.Close())
	}
	finder := e.environment.InterfaceFinder
	var interfaceAccess sync.Mutex
	interfaces := finder.Interfaces()
	element := finder.RegisterInterfaceUpdateCallback(func(updated []control.Interface) {
		interfaceAccess.Lock()
		changed := !slices.EqualFunc(interfaces, updated, control.Interface.Equals)
		interfaces = updated
		interfaceAccess.Unlock()
		if changed {
			select {
			case s.rebind <- struct{}{}:
			default:
			}
		}
	})
	s.unwatch = func() { finder.UnregisterInterfaceUpdateCallback(element) }
	config.Transport.DERPMap = regionMap(region)
	s.config = config
	err = s.engine.Update(config)
	if err != nil {
		return nil, E.Errors(err, s.close())
	}
	err = s.stack.Start()
	if err != nil {
		return nil, E.Errors(E.Cause(err, "start stack"), s.close())
	}
	err = s.engine.Resume()
	if err != nil {
		return nil, E.Errors(err, s.close())
	}
	s.wait.Go(func() { handler.run(s) })
	s.wait.Go(func() { s.maintain(region) })
	return s, nil
}

func (s *session) maintain(region *derp.Region) {
	var refresh <-chan time.Time
	var timer *time.Timer
	if s.derp.url != "" {
		timer = time.NewTimer(s.derp.next())
		defer timer.Stop()
		refresh = timer.C
	}
	for {
		select {
		case <-s.ctx.Done():
			return
		case <-s.rebind:
			err := s.engine.Rebind(s.ctx)
			if err != nil {
				s.logger.Error(E.Cause(err, "update network binding"))
			}
			s.signal()
		case <-refresh:
			if s.suspended.Load() {
				timer.Reset(derpMapRetryInterval)
				continue
			}
			next, err := s.derp.resolve(s.ctx)
			if err == nil && next != region {
				err = s.update(func(config *engine.Config) bool {
					config.Transport.DERPMap = regionMap(next)
					return true
				})
				if err != nil {
					s.logger.Error(E.Cause(err, "update DERP region"))
				} else {
					region = next
				}
			}
			timer.Reset(s.derp.next())
		}
	}
}

func (s *session) update(apply func(*engine.Config) bool) error {
	s.access.Lock()
	defer s.access.Unlock()
	next := s.config
	if !apply(&next) {
		return nil
	}
	err := s.engine.Update(next)
	if err != nil {
		return err
	}
	s.config = next
	return nil
}

func (s *session) peers() []key.NodePublic {
	s.access.Lock()
	defer s.access.Unlock()
	return common.Map(s.config.Transport.Peers, func(it peer.Config) key.NodePublic { return it.Key })
}

func (s *session) signal() {
	select {
	case s.refresh <- struct{}{}:
	default:
	}
}

func (s *session) setSuspended(suspended bool) {
	if suspended {
		s.suspended.Store(true)
		s.engine.Suspend()
	} else {
		err := s.engine.Resume()
		if err != nil {
			s.logger.Error(E.Cause(err, "resume session"))
		}
		s.suspended.Store(false)
	}
	s.signal()
}

func (s *session) close() error {
	s.cancel()
	s.unwatch()
	s.wait.Wait()
	return E.Errors(s.engine.Close(), s.stack.Close())
}
