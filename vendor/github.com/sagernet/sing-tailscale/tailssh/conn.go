package tailssh

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/sagernet/sing-tailscale"
	"github.com/sagernet/sing-tailscale/control"
	E "github.com/sagernet/sing/common/exceptions"
)

const (
	delegateTimeout       = 30 * time.Minute
	delegateRetryInterval = time.Second
	maxDelegateHops       = 10
)

type Forwarding uint8

const (
	ForwardingLocal Forwarding = iota
	ForwardingRemote
)

type Conn[U User[U]] struct {
	server      *Server[U]
	source      netip.AddrPort
	destination netip.AddrPort
	self        *control.Node
	peer        *control.Node
}

type AuthorizeRequest struct {
	SSHUser    string
	SendBanner func(message string) error
	Hold       func(deadline time.Time)
}

type Authorization[U User[U]] struct {
	ConnectionID string
	SSHUser      string
	LocalUser    U
	Action       *control.SSHAction
	Peer         *control.Node
	Profile      control.UserProfile

	conn     *Conn[U]
	decision *decision
	snapshot *tailscale.Snapshot
}

func (c *Conn[U]) Authorize(ctx context.Context, request AuthorizeRequest) (*Authorization[U], error) {
	snapshot := c.server.client.Snapshot()
	decision, user, err := c.evaluate(snapshot, request.SSHUser, c.server.lookupUser, time.Now())
	if err != nil {
		return nil, err
	}
	action := decision.action
	for hops := 0; ; hops++ {
		if action.Message != "" {
			err = request.SendBanner(action.Message)
			if err != nil {
				return nil, E.Cause(err, "send banner")
			}
		}
		if action.Reject {
			return nil, E.New("rejected by SSH policy")
		}
		if action.HoldAndDelegate == "" {
			break
		}
		if hops == maxDelegateHops {
			return nil, E.New("hold-and-delegate chain too long")
		}
		action, err = c.holdAndDelegate(ctx, request, decision.localUser, action.HoldAndDelegate)
		if err != nil {
			return nil, err
		}
	}
	if !action.Accept {
		return nil, E.New("SSH policy action neither accepts nor rejects")
	}
	peer := snapshot.PeerByIP(c.source.Addr())
	randomBytes := make([]byte, 5)
	rand.Read(randomBytes)
	return &Authorization[U]{
		ConnectionID: "ssh-conn-" + time.Now().UTC().Format("20060102T150405") + "-" + hex.EncodeToString(randomBytes),
		SSHUser:      request.SSHUser,
		LocalUser:    user,
		Action:       action,
		Peer:         peer,
		Profile:      snapshot.Network.UserProfiles[peer.User],
		conn:         c,
		decision:     decision,
		snapshot:     snapshot,
	}, nil
}

func (c *Conn[U]) holdAndDelegate(ctx context.Context, request AuthorizeRequest, localUser string, delegateURL string) (*control.SSHAction, error) {
	delegateURL = strings.NewReplacer(
		"$SRC_NODE_IP", url.QueryEscape(c.source.Addr().String()),
		"$SRC_NODE_ID", strconv.FormatInt(c.peer.ID, 10),
		"$DST_NODE_IP", url.QueryEscape(c.destination.Addr().String()),
		"$DST_NODE_ID", strconv.FormatInt(c.self.ID, 10),
		"$SSH_USER", url.QueryEscape(request.SSHUser),
		"$LOCAL_USER", url.QueryEscape(localUser),
	).Replace(delegateURL)
	deadline := time.Now().Add(delegateTimeout)
	if request.Hold != nil {
		request.Hold(deadline)
	}
	ctx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	for {
		action, err := c.server.client.SSHAction(ctx, delegateURL)
		if err == nil {
			return action, nil
		}
		if ctx.Err() != nil {
			return nil, E.Cause(err, "hold and delegate")
		}
		c.server.logger.WarnContext(ctx, "hold and delegate: ", err)
		select {
		case <-ctx.Done():
			return nil, E.Cause(err, "hold and delegate")
		case <-time.After(delegateRetryInterval):
		}
	}
}

func (c *Conn[U]) evaluate(snapshot *tailscale.Snapshot, sshUser string, lookup func(name string) (U, error), now time.Time) (*decision, U, error) {
	var user U
	peer := snapshot.PeerByIP(c.source.Addr())
	if peer == nil || peer.ID != c.peer.ID || peer.User != c.peer.User || peer.UnsignedPeerAPIOnly || snapshot.Network.Self.ID != c.self.ID {
		return nil, user, E.New("SSH peer identity changed")
	}
	lookupSSHUser := sync.OnceValues(func() (U, error) {
		return lookup(sshUser)
	})
	decision, err := match(snapshot.Network.SSHPolicy, matchRequest{
		peer:    peer,
		profile: snapshot.Network.UserProfiles[peer.User],
		source:  c.source.Addr(),
		sshUser: sshUser,
	}, now, func() bool {
		account, lookupErr := lookupSSHUser()
		return lookupErr == nil && !account.IsRoot()
	})
	if err != nil || decision.action.Reject {
		return decision, user, err
	}
	if decision.localUser == sshUser {
		user, err = lookupSSHUser()
	} else {
		user, err = lookup(decision.localUser)
	}
	if err != nil {
		return nil, user, E.Cause(err, "lookup local user ", decision.localUser)
	}
	return decision, user, nil
}

func (a *Authorization[U]) Watch(ctx context.Context) error {
	client := a.conn.server.client
	snapshot := a.snapshot
	expires := a.decision.expires
	timer := time.NewTimer(0)
	timer.Stop()
	defer timer.Stop()
	for {
		if !expires.IsZero() {
			timer.Reset(time.Until(expires))
		}
		select {
		case <-ctx.Done():
			return nil
		case <-snapshot.Changed:
			next := client.Snapshot()
			changed := next.Network != snapshot.Network
			snapshot = next
			if !changed {
				continue
			}
		case <-timer.C:
			snapshot = client.Snapshot()
		}
		timer.Stop()
		fresh, err := a.check(snapshot, a.lookupUser)
		if err != nil {
			return err
		}
		expires = fresh.expires
	}
}

func (a *Authorization[U]) CheckSession() error {
	_, err := a.check(a.conn.server.client.Snapshot(), a.lookupUser)
	return err
}

func (a *Authorization[U]) CheckForwarding(forwarding Forwarding) (bool, error) {
	var permitted bool
	switch forwarding {
	case ForwardingLocal:
		permitted = a.Action.AllowLocalPortForwarding
	case ForwardingRemote:
		permitted = a.Action.AllowRemotePortForwarding
	}
	if !permitted {
		return false, nil
	}
	_, err := a.check(a.conn.server.client.Snapshot(), func(string) (U, error) {
		return a.LocalUser, nil
	})
	if err != nil {
		return false, err
	}
	return true, nil
}

func (a *Authorization[U]) check(snapshot *tailscale.Snapshot, lookup func(name string) (U, error)) (*decision, error) {
	now := time.Now()
	fresh, user, err := a.conn.evaluate(snapshot, a.SSHUser, lookup, now)
	if err != nil {
		return nil, err
	}
	err = a.decision.recheck(a.Action, fresh, now)
	if err != nil {
		return nil, err
	}
	if !user.SameAccount(a.LocalUser) {
		return nil, E.New("local user ", fresh.localUser, " changed identity")
	}
	return fresh, nil
}

func (a *Authorization[U]) lookupUser(name string) (U, error) {
	user, err := a.conn.server.lookupUser(name)
	if err != nil && name == a.decision.localUser && !errors.Is(err, ErrUserNotFound) {
		a.conn.server.logger.Warn("SSH policy recheck: lookup local user ", name, ": ", err, ", retaining identity")
		return a.LocalUser, nil
	}
	return user, err
}
