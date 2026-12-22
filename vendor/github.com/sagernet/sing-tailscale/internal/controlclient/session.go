package controlclient

import (
	"context"
	"errors"
	"math/rand/v2"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-tailscale/control"
	"github.com/sagernet/sing-tailscale/internal/identity"
	"github.com/sagernet/sing-tailscale/key"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
)

type Event interface {
	controlEvent()
}

type LoginRequired struct {
	URL string
}

type Registered struct {
	NodeKey           key.NodePrivate
	MachineAuthorized bool
	user              control.UserProfile
}

type MapUpdated struct {
	Network *control.NetworkMap
}

type KeyExpired struct{}

type AccessRevoked struct{}

type LockFailed struct {
	Err error
}

func (LoginRequired) controlEvent() {}
func (Registered) controlEvent()    {}
func (MapUpdated) controlEvent()    {}
func (KeyExpired) controlEvent()    {}
func (AccessRevoked) controlEvent() {}
func (LockFailed) controlEvent()    {}

type Session struct {
	Client     *Client
	ctx        context.Context
	profile    *identity.Profile
	registered *Registered
	events     chan Event
	login      operation
	maps       operation

	reportAccess  sync.Mutex
	host          control.Hostinfo
	online        bool
	endpoints     []netip.AddrPort
	endpointTypes []int
	changes       chan struct{}
	streaming     atomic.Bool
}

func NewSession(ctx context.Context, options SessionOptions) (*Session, error) {
	if options.Ephemeral {
		options.StateDirectory = ""
	}
	profile, authority, err := identity.Open(ctx, options.StateDirectory, options.ServerURL)
	if err != nil {
		return nil, err
	}
	client, err := NewClient(Options{
		SessionOptions: options,
		MachineKey:     profile.MachineKey,
		TailnetLock:    authority,
	})
	if err != nil {
		return nil, err
	}
	return &Session{
		Client:  client,
		ctx:     ctx,
		profile: profile,
		host:    options.Hostinfo,
		events:  make(chan Event),
		changes: make(chan struct{}, 1),
	}, nil
}

func (s *Session) Events() <-chan Event {
	return s.events
}

func sendEvent(ctx context.Context, events chan<- Event, event Event) bool {
	select {
	case events <- event:
		return true
	case <-ctx.Done():
		return false
	}
}

func (s *Session) Suspend(keepLogin bool) {
	if keepLogin {
		s.maps.stop()
	} else {
		s.stopWorkers()
		s.Client.closeIdleConnections()
	}
}

func (s *Session) stopWorkers() {
	s.login.stop()
	s.maps.stop()
}

func (s *Session) Close() error {
	s.stopWorkers()
	if s.Client.options.Ephemeral {
		ctx, cancel := context.WithTimeout(context.WithoutCancel(s.ctx), 3*time.Second)
		defer cancel()
		if err := s.expire(ctx); err != nil {
			s.Client.options.Logger.Debug(E.Cause(err, "expire ephemeral node"))
		}
	}
	s.Client.closeIdleConnections()
	return nil
}

type operation struct {
	cancel context.CancelFunc
	worker sync.WaitGroup
}

func (o *operation) start(ctx context.Context, run func(context.Context)) {
	ctx, o.cancel = context.WithCancel(ctx)
	o.worker.Go(func() {
		run(ctx)
	})
}

func (o *operation) stop() {
	if o.cancel != nil {
		o.cancel()
		o.worker.Wait()
		o.cancel = nil
	}
}

func (s *Session) Login(interactive bool) {
	s.login.stop()
	if !interactive {
		s.maps.stop()
	}
	registered := s.registered
	s.login.start(s.ctx, func(ctx context.Context) {
		if !interactive && registered != nil {
			s.Client.options.Logger.DebugContext(ctx, "resuming existing node registration")
			sendEvent(ctx, s.events, *registered)
			return
		}
		s.register(ctx, interactive)
	})
}

func (s *Session) Apply(event Event) {
	switch update := event.(type) {
	case Registered:
		s.stopWorkers()
		if update.NodeKey != s.profile.NodeKey() {
			if err := s.profile.Register(update.NodeKey, update.user); err != nil {
				s.Client.options.Logger.Error(E.Cause(err, "save node identity"))
			}
		}
		s.registered = &update
	case MapUpdated:
		s.registered.MachineAuthorized = update.Network.Self.MachineAuthorized
	case KeyExpired, AccessRevoked:
		s.maps.stop()
		s.registered = nil
		if s.login.cancel == nil {
			_, expired := event.(KeyExpired)
			s.Login(expired)
		}
	}
}

func (s *Session) Streaming() bool {
	return s.streaming.Load()
}

func (s *Session) Watch() {
	s.maps.start(s.ctx, s.subscribe)
}

func (s *Session) SetNetworkInfo(info control.NetInfo, endpoints []netip.AddrPort, endpointTypes []int) {
	s.reportAccess.Lock()
	defer s.reportAccess.Unlock()
	s.host.NetInfo = &info
	s.endpoints, s.endpointTypes = endpoints, endpointTypes
	if s.online {
		s.notify()
	}
}

func (s *Session) ClearNetworkInfo() {
	s.reportAccess.Lock()
	defer s.reportAccess.Unlock()
	s.host.NetInfo = nil
	s.endpoints, s.endpointTypes = nil, nil
}

func (s *Session) SetHostinfo(exitNodeID string, services []control.Service, online bool) {
	s.reportAccess.Lock()
	defer s.reportAccess.Unlock()
	if !online {
		s.endpoints, s.endpointTypes = nil, nil
	}
	if s.online == online && s.host.ExitNodeID == exitNodeID && slices.Equal(s.host.Services, services) {
		return
	}
	s.online = online
	s.host.ExitNodeID = exitNodeID
	s.host.Services = services
	s.notify()
}

func (s *Session) notify() {
	select {
	case s.changes <- struct{}{}:
	default:
	}
}

func (s *Session) SetDNS(ctx context.Context, name, value string) error {
	return s.Client.SetDNS(ctx, s.profile.NodeKey().Public(), name, value)
}

type backoff time.Duration

func (b *backoff) wait(ctx context.Context, log logger.ContextLogger, operation string, err error) bool {
	first := *b == 0
	*b = min(max(*b*2, backoff(time.Second)), backoff(time.Minute))
	delay := time.Duration(*b)/2 + rand.N(time.Duration(*b)/2)
	if response, ok := errors.AsType[*HTTPError](err); ok {
		delay = max(delay, response.RetryAfter)
	}
	if first {
		log.TraceContext(ctx, "retry ", operation, " in ", delay.Round(time.Millisecond))
	} else {
		log.TraceContext(ctx, "retry ", operation, " in ", delay.Round(time.Millisecond), ": ", err)
	}
	select {
	case <-ctx.Done():
		return false
	case <-time.After(delay):
		return true
	}
}
