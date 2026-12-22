package tailssh

import (
	"context"
	"net/netip"

	"github.com/sagernet/sing-tailscale"
	"github.com/sagernet/sing-tailscale/control"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
)

var ErrUserNotFound = E.New("user not found")

type User[U any] interface {
	IsRoot() bool
	SameAccount(other U) bool
}

type Options[U User[U]] struct {
	Context    context.Context
	Client     *tailscale.Client
	Logger     logger.ContextLogger
	LookupUser func(name string) (U, error)
}

type Server[U User[U]] struct {
	ctx        context.Context
	client     *tailscale.Client
	logger     logger.ContextLogger
	lookupUser func(name string) (U, error)
}

type TerminationError struct {
	Message string
}

func (e *TerminationError) Error() string {
	return e.Message
}

func NewServer[U User[U]](options Options[U]) *Server[U] {
	if options.Logger == nil {
		options.Logger = logger.NOP()
	}
	return &Server[U]{
		ctx:        options.Context,
		client:     options.Client,
		logger:     options.Logger,
		lookupUser: options.LookupUser,
	}
}

func (s *Server[U]) NewConn(source, destination netip.AddrPort) (*Conn[U], error) {
	source = netip.AddrPortFrom(source.Addr().Unmap(), source.Port())
	destination = netip.AddrPortFrom(destination.Addr().Unmap(), destination.Port())
	snapshot := s.client.Snapshot()
	peer := snapshot.PeerByIP(source.Addr())
	switch {
	case peer == nil:
		return nil, E.New("unknown peer ", source.Addr())
	case peer.UnsignedPeerAPIOnly:
		return nil, E.New("peer ", source.Addr(), " is restricted to the peer API")
	case snapshot.Network.SSHPolicy == nil:
		return nil, E.New("no SSH policy")
	}
	return &Conn[U]{
		server:      s,
		source:      source,
		destination: destination,
		self:        snapshot.Network.Self,
		peer:        peer,
	}, nil
}

func (s *Server[U]) report(event control.SSHEvent, failure *control.SSHRecorderFailureAction) {
	if failure == nil || failure.NotifyURL == "" {
		return
	}
	ctx, cancel := context.WithTimeout(s.ctx, reportTimeout)
	defer cancel()
	err := s.client.ReportSSHEvent(ctx, failure.NotifyURL, event)
	if err != nil {
		s.logger.Warn("report SSH recording failure: ", err)
	}
}
