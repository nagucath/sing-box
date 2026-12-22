package wireguard

import (
	"context"
	"math/rand/v2"
	"net"
	"time"

	"github.com/sagernet/sing/common/buf"
	E "github.com/sagernet/sing/common/exceptions"
)

const (
	rekeyAfterTime      = 120 * time.Second
	rejectAfterTime     = 180 * time.Second
	rekeyTimeout        = 5 * time.Second
	handshakeTimeout    = 90 * time.Second
	keepaliveTimeout    = 10 * time.Second
	rekeyAfterMessages  = 1 << 60
	rejectAfterMessages = 1<<64 - 1<<13 - 1
)

type timers struct {
	timer                             *time.Timer
	armed                             time.Time
	retry, giveUp                     time.Time
	unanswered, keepalive, persistent time.Time
	erase                             time.Time
}

func (p *Peer[T]) schedule() {
	t := &p.timers
	var first time.Time
	for _, deadline := range [...]time.Time{t.retry, t.unanswered, t.keepalive, t.persistent, t.erase} {
		if !deadline.IsZero() && (first.IsZero() || deadline.Before(first)) {
			first = deadline
		}
	}
	if first.IsZero() || !p.enabled || !t.armed.IsZero() && !first.Before(t.armed) {
		return
	}
	t.armed = first
	if t.timer == nil {
		t.timer = time.AfterFunc(time.Until(first), p.tick)
	} else {
		t.timer.Reset(time.Until(first))
	}
}

func (p *Peer[T]) requestHandshake(now time.Time) {
	t := &p.timers
	if !t.retry.IsZero() {
		return
	}
	t.retry = now
	if earliest := p.lastInitiated.Add(rekeyTimeout); earliest.After(now) {
		t.retry = earliest
	}
	t.giveUp = now.Add(handshakeTimeout)
	p.schedule()
}

func (p *Peer[T]) authenticated(now time.Time) {
	if interval := p.options.PersistentKeepalive; interval != 0 {
		p.timers.persistent = now.Add(interval)
	}
}

func due(deadline, now time.Time) bool {
	return !deadline.IsZero() && !now.Before(deadline)
}

func (p *Peer[T]) tick() {
	p.access.Lock()
	t := &p.timers
	now := time.Now()
	if !due(t.armed, now) {
		p.access.Unlock()
		return
	}
	t.armed = time.Time{}
	if due(t.erase, now) {
		t.erase = time.Time{}
		p.dropKeys()
	}
	if due(t.unanswered, now) {
		t.unanswered = time.Time{}
		p.device.options.Logger.Debug(p, ": no response for ", keepaliveTimeout+rekeyTimeout)
		p.requestHandshake(now)
	}
	keepalive := due(t.keepalive, now) || due(t.persistent, now)
	if keepalive {
		t.keepalive = time.Time{}
		t.persistent = time.Time{}
	}
	var packet []byte
	var retry bool
	if due(t.retry, now) {
		if due(t.giveUp, now) {
			if len(p.staged) != 0 {
				p.device.options.Logger.Warn(p, ": handshake timed out after ", handshakeTimeout, ", queued packets dropped: ", len(p.staged))
			} else {
				p.device.options.Logger.Debug(p, ": handshake timed out after ", handshakeTimeout)
			}
			p.forgetInitiation()
			buf.ReleaseMulti(p.takeStaged())
			if t.persistent.IsZero() {
				p.authenticated(now)
			}
		} else {
			retry = p.initiation != nil
			packet = p.initiate(now)
			t.retry = now.Add(rekeyTimeout + rand.N(334*time.Millisecond))
		}
	}
	p.schedule()
	if packet != nil {
		destination := p.options.Endpoint
		p.writers.Add(1)
		p.access.Unlock()
		defer p.writers.Done()
		if err := destination.SendInitiation(p.device.handshakeBuffer(packet)); err != nil && !E.IsMulti(err, net.ErrClosed, context.Canceled) {
			if retry {
				p.device.options.Logger.Debug(E.Cause(err, p, ": send handshake initiation"))
			} else {
				p.device.options.Logger.Warn(E.Cause(err, p, ": send handshake initiation"))
			}
		}
		return
	}
	if keepalive {
		p.transmit(nil, true)
	}
	p.access.Unlock()
}
