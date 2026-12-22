package controlclient

import (
	"context"
	"time"

	"github.com/sagernet/sing-tailscale/key"
	E "github.com/sagernet/sing/common/exceptions"
)

func (s *Session) register(ctx context.Context, interactive bool) {
	privateKey := s.profile.NodeKey()
	request := RegisterRequest{
		Hostinfo:  &s.Client.options.Hostinfo,
		Ephemeral: s.Client.options.Ephemeral,
	}
	if privateKey.IsZero() || interactive {
		if !privateKey.IsZero() {
			request.OldNodeKey = privateKey.Public()
		}
		privateKey = key.NewNode()
		if !interactive {
			request.AuthKey = s.Client.options.AuthKey
		}
	}
	request.NodeKey = privateKey.Public()
	log := s.Client.options.Logger
	log.DebugContext(ctx, "registering node with ", s.Client.server.Host)
	var retry backoff
	for ctx.Err() == nil {
		response, err := s.Client.Register(ctx, request)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			if retry == 0 {
				log.WarnContext(ctx, E.Cause(err, "register Tailscale node"))
			}
			if !retry.wait(ctx, log, "node registration", err) {
				return
			}
			continue
		}
		switch {
		case response.NodeKeyExpired:
			if !sendEvent(ctx, s.events, KeyExpired{}) {
				return
			}
			request.OldNodeKey = request.NodeKey
			privateKey = key.NewNode()
			request.NodeKey = privateKey.Public()
			request.Followup = ""
		case response.AuthURL != "":
			if request.Followup != response.AuthURL && !sendEvent(ctx, s.events, LoginRequired{URL: response.AuthURL}) {
				return
			}
			request.Followup = response.AuthURL
			request.AuthKey = ""
			retry = 0
		default:
			if response.MachineAuthorized {
				log.InfoContext(ctx, "logged in to ", s.Client.server.Host)
			}
			user := response.Login
			user.ID = response.User.ID
			sendEvent(ctx, s.events, Registered{NodeKey: privateKey, MachineAuthorized: response.MachineAuthorized, user: user})
			return
		}
	}
}

func (s *Session) expire(ctx context.Context) error {
	privateKey := s.profile.NodeKey()
	if privateKey.IsZero() {
		return nil
	}
	_, err := s.Client.Register(ctx, RegisterRequest{
		Hostinfo:  &s.Client.options.Hostinfo,
		NodeKey:   privateKey.Public(),
		Ephemeral: s.Client.options.Ephemeral,
		Expiry:    time.Unix(1, 0),
	})
	return err
}

func (s *Session) Logout(ctx context.Context) (bool, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(s.ctx, cancel)
	defer stop()
	if err := s.expire(ctx); err != nil {
		return false, err
	}
	s.stopWorkers()
	s.registered = nil
	err := s.profile.Logout()
	s.Login(true)
	if err != nil {
		return true, E.Cause(err, "clear node identity")
	}
	return true, nil
}
