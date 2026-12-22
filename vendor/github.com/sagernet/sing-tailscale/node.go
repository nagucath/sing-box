package tailscale

import (
	"context"
	"net/netip"
	"time"

	"github.com/sagernet/sing-tailscale/control"
	"github.com/sagernet/sing-tailscale/derp"
	"github.com/sagernet/sing-tailscale/internal/controlclient"
	"github.com/sagernet/sing-tailscale/internal/engine"
	"github.com/sagernet/sing-tailscale/key"
	E "github.com/sagernet/sing/common/exceptions"
)

type node struct {
	ctx     context.Context
	options Options
	runtime StartOptions
	control *controlclient.Session
	publish func(Snapshot, *engine.Session)

	state       string
	authURL     string
	manualLogin bool
	lockError   error
	view        networkView
	exit        string
	exitStacks  map[string]*exitStack

	session     *engine.Session
	nodeKey     key.NodePublic
	discoKey    key.DiscoPrivate
	device      InterfaceConfig
	services    []control.Service
	local       []netip.Prefix
	issuedDERP  *derp.Map
	localDERP   *derp.Map
	client      *Client
	peerAPIPort uint16
	disableIPv6 bool

	retry   <-chan time.Time
	pending controlclient.Event
}

func (n *node) run(c *Client) {
	defer close(c.done)
	defer func() {
		n.leave()
		n.authURL = ""
		n.transition(StateStopped, nil)
		n.runtime.Logger.Debug("closed node")
	}()
	if n.state == StateStarting {
		n.control.Login(false)
	}
	var retryRebind <-chan time.Time
	for {
		select {
		case <-n.ctx.Done():
			return
		case request := <-c.changes:
			err := request.ctx.Err()
			if err == nil {
				err = request.apply(n)
			}
			request.result <- err
		case event := <-n.control.Events():
			n.control.Apply(event)
			n.handle(event, c.suspended.Load())
		case <-n.retry:
			n.handle(n.pending, c.suspended.Load())
		case <-c.wake:
			if c.suspended.Load() {
				n.suspend()
			} else if n.state == StateStopped {
				n.login(false)
			}
		case <-retryRebind:
			retryRebind = nil
			c.Rebind()
		case <-c.rebind:
			retryRebind = nil
			if n.state == StateRunning {
				if err := n.rebind(); err != nil {
					// The old UDP sockets have already closed. A transient address
					// loss must not depend on a second interface notification.
					retryRebind = time.After(5 * time.Second)
					n.runtime.Logger.Warn(E.Cause(err, "rebind tunnel"))
				} else {
					n.runtime.Logger.Debug("rebound tunnel to updated network")
				}
			}
		}
	}
}

func (n *node) transition(state string, lockError error) {
	if state != n.state {
		switch state {
		case StateNeedsMachineAuth:
			n.runtime.Logger.Info("waiting for device authorization")
		case StateRunning:
			switch n.state {
			case StateNeedsMachineAuth:
				n.runtime.Logger.Info("device authorized")
			case StateNeedsTailnetLock:
				n.runtime.Logger.Info("tailnet lock verified")
			}
		case StateStopped:
			if n.ctx.Err() == nil {
				n.runtime.Logger.Debug("suspended node")
			}
		case StateStarting:
			if n.state == StateStopped {
				n.runtime.Logger.Debug("resuming node")
			} else {
				n.runtime.Logger.Debug("starting node")
			}
		}
	}
	n.state, n.lockError = state, lockError
	n.notify()
}

func (n *node) notify() {
	var active *engine.Session
	if n.state == StateRunning {
		active = n.session
	}
	snapshot := Snapshot{State: n.state, AuthURL: n.authURL, LockError: n.lockError, networkView: n.view}
	if n.authURL != "" {
		snapshot.State = StateNeedsLogin
	}
	n.control.SetHostinfo(n.view.exitID(), n.services, active != nil)
	n.publish(snapshot, active)
}

func (n *node) login(interactive bool) {
	n.pending, n.retry = nil, nil
	n.manualLogin = interactive
	n.authURL = ""
	if n.state != StateRunning {
		n.transition(StateStarting, nil)
	}
	n.control.Login(interactive)
}

func (n *node) handle(event controlclient.Event, suspended bool) {
	_, retryingMap := n.pending.(controlclient.MapUpdated)
	n.pending, n.retry = nil, nil
	var err error
	switch update := event.(type) {
	case controlclient.LoginRequired:
		n.authURL = update.URL
		n.notify()
		n.runtime.Logger.Info("waiting for authentication: ", update.URL)
		n.client.browseURL(update.URL)
	case controlclient.Registered:
		if n.session != nil && n.nodeKey != update.NodeKey.Public() {
			n.leave()
		}
		n.manualLogin = false
		n.authURL = ""
		if suspended {
			n.suspend()
			return
		}
		if !update.MachineAuthorized {
			n.revoke(StateNeedsMachineAuth, nil)
		} else {
			n.transition(StateStarting, nil)
		}
		err = n.watch(update.NodeKey)
	case controlclient.MapUpdated:
		if suspended {
			n.suspend()
			return
		}
		if !update.Network.Self.MachineAuthorized {
			n.revoke(StateNeedsMachineAuth, nil)
			return
		}
		err = n.apply(update.Network, n.exit, true)
		if err == nil {
			if retryingMap {
				n.runtime.Logger.Debug("network configuration recovered")
			}
			n.transition(StateRunning, nil)
		}
	case controlclient.KeyExpired, controlclient.AccessRevoked:
		if _, expired := event.(controlclient.KeyExpired); expired {
			n.runtime.Logger.Info("node key expired")
		} else {
			n.runtime.Logger.Info("access to tailnet revoked")
		}
		n.leave()
		n.transition(StateStarting, nil)
	case controlclient.LockFailed:
		if n.lockError == nil || n.lockError.Error() != update.Err.Error() {
			n.runtime.Logger.Error(update.Err)
		}
		n.revoke(StateNeedsTailnetLock, update.Err)
	}
	if err != nil {
		n.runtime.Logger.Error(err)
		n.pending = event
		n.retry = time.After(5 * time.Second)
	}
}

func (n *node) revoke(state string, err error) {
	n.view = emptyView()
	n.pruneExitStacks(&n.view)
	if n.session != nil {
		n.session.Suspend()
		if clearErr := n.session.Update(engine.Config{}); clearErr != nil {
			n.runtime.Logger.Error(E.Cause(clearErr, "clear unauthorized node"))
		}
	}
	if clearErr := n.configure(InterfaceConfig{}); clearErr != nil {
		n.runtime.Logger.Error(E.Cause(clearErr, "clear interface"))
	}
	n.transition(state, err)
}

func (n *node) apply(network *control.NetworkMap, exit string, online bool) error {
	resume := online && n.state != StateRunning
	if resume {
		n.updateLocalRoutes()
	}
	n.localizeDERP(network)
	next, err := compile(network, preferences{
		acceptRoutes:  n.options.AcceptRoutes,
		advertised:    n.options.AdvertiseRoutes,
		advertiseExit: n.options.AdvertiseExitNode,
		exit:          exit,
		local:         n.local,
		client:        n.client,
	}, &n.view)
	if err != nil {
		return E.Cause(err, "compile network map")
	}
	n.pruneExitStacks(&next.view)
	if online {
		if err = n.session.Update(next.session); err != nil {
			return E.Cause(err, "configure tunnel")
		}
		for id, stack := range n.exitStacks {
			peer := next.view.peersByID[id]
			if peer == nil {
				continue
			}
			err = stack.link.Attach(n.session, peer.Key, stack.WriteInboundBuffers)
			if err != nil {
				return E.Cause(err, "update exit node ", id)
			}
		}
		if err = n.configure(next.device); err != nil {
			return E.Cause(err, "configure interface")
		}
		if resume {
			if err = n.session.Resume(); err != nil {
				return E.Cause(err, "start tunnel")
			}
			if n.view.Network != nil {
				n.runtime.Logger.Debug("resumed node")
			}
		}
	}
	n.logNetwork(next, exit)
	n.view = next.view
	n.exit = exit
	return nil
}

func (s *networkView) exitID() string {
	if s.ExitNode != nil {
		return s.ExitNode.StableID
	}
	return ""
}
