package wireguard

import (
	"encoding/base64"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-wireguard/internal/cookie"
	"github.com/sagernet/sing-wireguard/internal/noise"
	"github.com/sagernet/sing-wireguard/internal/replay"
	"github.com/sagernet/sing/common/buf"
	E "github.com/sagernet/sing/common/exceptions"
)

type Peer[T any] struct {
	device    *Device[T]
	publicKey [32]byte
	shared    [32]byte
	cookies   *cookie.Generator
	state     T

	access         sync.Mutex
	options        PeerOptions
	enabled        bool
	writeUnmatched func([]*buf.Buffer) error

	lastTimestamp           [12]byte
	lastAccepted            time.Time
	lastInitiated           time.Time
	initiation              *initiation
	previous, current, next *keypair
	staged                  []*buf.Buffer
	timers                  timers

	outbound      chan *outboundBatch
	generation    uint64
	queue         atomic.Pointer[outboundQueue]
	queued        int
	space         *sync.Cond
	receiveAccess sync.Mutex
	inbound       chan *inboundBatch
	writers       sync.WaitGroup
}

type initiation struct {
	index uint32
	state *noise.Initiator
}

type keypair struct {
	noise.Keys
	index     uint32
	created   time.Time
	initiator bool
	counter   uint64
	replay    replay.Filter
}

func (p *Peer[T]) State() T {
	return p.state
}

func (p *Peer[T]) SetUnmatchedReceiver(write func([]*buf.Buffer) error) {
	p.access.Lock()
	p.writeUnmatched = write
	p.access.Unlock()
}

func (p *Peer[T]) PublicKey() [32]byte {
	return p.publicKey
}

func (p *Peer[T]) String() string {
	key := base64.RawStdEncoding.EncodeToString(p.publicKey[:])
	return "peer(" + key[:4] + "…" + key[len(key)-4:] + ")"
}

func (p *Peer[T]) Active() bool {
	p.access.Lock()
	defer p.access.Unlock()
	return p.active(time.Now())
}

func (p *Peer[T]) active(now time.Time) bool {
	return p.current != nil && now.Sub(p.current.created) < rejectAfterTime
}

func (p *Peer[T]) logPacketResult(operation string, err error, failures int) int {
	if err == nil {
		p.device.options.Logger.Debug(p, ": ", operation, " resumed (failed batches: ", failures, ")")
		return 0
	}
	if E.IsClosedOrCanceled(err) {
		return failures
	}
	if failures == 0 {
		p.device.options.Logger.Warn(E.Cause(err, p, ": ", operation, " failed"))
	}
	return failures + 1
}

func (p *Peer[T]) configure(options PeerOptions, running bool) {
	p.access.Lock()
	defer p.access.Unlock()
	if options.PreSharedKey != p.options.PreSharedKey || options.Hybrid != p.options.Hybrid {
		p.dropKeys()
	}
	previous := p.options.PersistentKeepalive
	p.options = options
	p.enabled = running
	if running && previous != options.PersistentKeepalive {
		if options.PersistentKeepalive > 0 {
			p.timers.persistent = time.Now()
		} else {
			p.timers.persistent = time.Time{}
		}
		p.schedule()
	}
}

func (p *Peer[T]) start() {
	p.access.Lock()
	defer p.access.Unlock()
	p.enabled = true
	if p.current != nil {
		p.timers.erase = p.current.created.Add(3 * rejectAfterTime)
	}
	if p.current != nil || p.options.PersistentKeepalive > 0 {
		p.timers.keepalive = time.Now()
	}
	p.schedule()
}

func (p *Peer[T]) stop(remove bool) {
	p.access.Lock()
	p.enabled = false
	if p.timers.timer != nil {
		p.timers.timer.Stop()
	}
	p.timers = timers{}
	p.resetOutbound(p.device.network.Load().generation + 1)
	if remove {
		p.dropKeys()
		clear(p.shared[:])
	} else {
		p.forgetInitiation()
	}
	if p.outbound != nil {
		close(p.outbound)
		p.outbound = nil
	}
	p.access.Unlock()

	p.receiveAccess.Lock()
	if p.inbound != nil {
		close(p.inbound)
		p.inbound = nil
	}
	p.receiveAccess.Unlock()
	p.writers.Wait()
}

func (p *Peer[T]) Restart() {
	p.access.Lock()
	defer p.access.Unlock()
	p.dropKeys()
	p.lastInitiated = time.Time{}
	p.requestHandshake(time.Now())
}

func (p *Peer[T]) forgetInitiation() {
	if p.initiation != nil {
		p.device.deleteIndex(p.initiation.index)
		p.initiation = nil
	}
	p.timers.retry = time.Time{}
}

func (p *Peer[T]) discard(pair *keypair) {
	if pair != nil {
		p.device.deleteIndex(pair.index)
	}
}

func (p *Peer[T]) dropKeys() {
	p.forgetInitiation()
	p.discard(p.previous)
	p.discard(p.current)
	p.discard(p.next)
	p.previous, p.current, p.next = nil, nil, nil
	p.space.Broadcast()
}

func (p *Peer[T]) session(index uint32) *keypair {
	for _, pair := range [...]*keypair{p.current, p.next, p.previous} {
		if pair != nil && pair.index == index {
			return pair
		}
	}
	return nil
}

func (p *Peer[T]) promote(pair *keypair) {
	if p.active(time.Now()) {
		p.device.options.Logger.Trace(p, ": session rekeyed")
	} else {
		p.device.options.Logger.Debug(p, ": handshake complete")
	}
	p.discard(p.previous)
	if p.next != nil && p.next != pair {
		p.discard(p.current)
		p.previous = p.next
	} else {
		p.previous = p.current
	}
	p.current = pair
	p.space.Broadcast()
	p.next = nil
	p.timers.retry = time.Time{}
	p.timers.unanswered = time.Time{}
	if p.options.OnSession != nil {
		if packet := p.options.OnSession(); packet != nil {
			p.staged = slices.Insert(p.staged, 0, packet)
			p.device.staged.Add(1)
		}
	}
}
