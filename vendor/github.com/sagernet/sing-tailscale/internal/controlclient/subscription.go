package controlclient

import (
	"context"
	"errors"
	"maps"
	"net/http"
	"sync"
	"time"

	"github.com/sagernet/sing-tailscale/control"
	"github.com/sagernet/sing-tailscale/internal/tailnetlock"
	"github.com/sagernet/sing-tailscale/key"
	E "github.com/sagernet/sing/common/exceptions"
)

type subscription struct {
	*Session
	nodeKey key.NodePublic
}

func (s *Session) subscribe(ctx context.Context) {
	ctx, cancel := context.WithCancel(ctx)
	sub := subscription{Session: s, nodeKey: s.profile.NodeKey().Public()}
	updates := make(chan Event)
	var workers sync.WaitGroup
	workers.Go(func() {
		sub.poll(ctx, updates)
	})
	workers.Go(func() {
		sub.advertise(ctx)
	})
	defer func() {
		cancel()
		workers.Wait()
	}()

	var network *control.NetworkMap
	var expiry <-chan time.Time
	for {
		select {
		case <-ctx.Done():
			return
		case event := <-updates:
			switch update := event.(type) {
			case MapUpdated:
				network = update.Network
			case AccessRevoked:
				sendEvent(ctx, s.events, update)
				return
			case LockFailed:
				network, expiry = nil, nil
				if !sendEvent(ctx, s.events, update) {
					return
				}
				continue
			}
		case <-expiry:
		}
		now := time.Now()
		self := network.Self
		if self.Expired || !self.KeyExpiry.IsZero() && !self.KeyExpiry.After(now) {
			sendEvent(ctx, s.events, KeyExpired{})
			return
		}
		effective, next := expirePeers(network, now)
		expiry = nil
		if !next.IsZero() {
			expiry = time.After(time.Until(next))
		}
		if !sendEvent(ctx, s.events, MapUpdated{Network: effective}) {
			return
		}
	}
}

func (s *subscription) request() MapRequest {
	s.reportAccess.Lock()
	defer s.reportAccess.Unlock()
	host := s.host
	request := MapRequest{NodeKey: s.nodeKey, DiscoKey: s.Client.options.DiscoKey, Hostinfo: &host}
	if s.online {
		request.Endpoints = s.endpoints
		request.EndpointTypes = s.endpointTypes
	}
	return request
}

func (s *subscription) poll(ctx context.Context, updates chan<- Event) {
	log := s.Client.options.Logger
	log.DebugContext(ctx, "subscribing to network map")
	var established bool
	var retry backoff
	for {
		first := true
		request := s.request()
		err := s.Client.Watch(ctx, request, func(network *control.NetworkMap) error {
			if first {
				if established {
					log.DebugContext(ctx, "control stream resumed")
				} else {
					log.DebugContext(ctx, "control stream established")
					established = true
				}
				retry = 0
				s.streaming.Store(true)
				if err := s.profile.Update(network); err != nil {
					log.ErrorContext(ctx, E.Cause(err, "save Tailscale profile"))
				}
				if request.Hostinfo.NetInfo != nil {
					s.notify()
				}
				first = false
			}
			if !sendEvent(ctx, updates, MapUpdated{Network: network}) {
				return ctx.Err()
			}
			return nil
		})
		s.streaming.Store(false)
		if ctx.Err() != nil {
			return
		}
		if response, ok := errors.AsType[*HTTPError](err); ok &&
			(response.StatusCode == http.StatusUnauthorized || response.StatusCode == http.StatusForbidden) {
			sendEvent(ctx, updates, AccessRevoked{})
			return
		}
		if errors.Is(err, tailnetlock.ErrUnverified) {
			if !sendEvent(ctx, updates, LockFailed{Err: err}) {
				return
			}
		} else if !first {
			log.DebugContext(ctx, E.Cause(err, "control stream interrupted"))
		} else if retry == 0 {
			log.WarnContext(ctx, E.Cause(err, "receive network map"))
		}
		if !retry.wait(ctx, log, "network map subscription", err) {
			return
		}
	}
}

func (s *subscription) advertise(ctx context.Context) {
	log := s.Client.options.Logger
	for {
		select {
		case <-ctx.Done():
			return
		case <-s.changes:
		}
		var retry backoff
		for {
			updateCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
			err := s.Client.Update(updateCtx, s.request())
			cancel()
			if err == nil {
				if retry != 0 {
					log.DebugContext(ctx, "endpoint publication resumed")
				}
				break
			}
			if ctx.Err() != nil {
				return
			}
			if retry == 0 {
				log.WarnContext(ctx, E.Cause(err, "publish endpoints"))
			}
			if !retry.wait(ctx, log, "endpoint publication", err) {
				return
			}
		}
	}
}

func expirePeers(network *control.NetworkMap, now time.Time) (*control.NetworkMap, time.Time) {
	next := network.Self.KeyExpiry
	result := network
	for id, peer := range network.Peers {
		if peer.Expired || peer.KeyExpiry.IsZero() {
			continue
		}
		if peer.KeyExpiry.After(now) {
			if next.IsZero() || peer.KeyExpiry.Before(next) {
				next = peer.KeyExpiry
			}
			continue
		}
		if result == network {
			updated := *network
			updated.Peers = maps.Clone(network.Peers)
			result = &updated
		}
		expired := *peer
		expired.Expired = true
		result.Peers[id] = &expired
	}
	return result, next
}
