package wireguard

import (
	"io"
	"net/netip"
	"sync"

	"github.com/sagernet/sing/common/buf"
)

const (
	queueSize        = 1024
	maxQueuedPackets = 1024
)

type outboundQueue struct {
	io.Closer
	generation uint64
}

func (d *Device[T]) OutboundQueue(destination netip.Addr) io.Closer {
	view := d.network.Load()
	generation := view.generation
	peer, _ := view.routes.Lookup(destination)
	if peer == nil {
		return nil
	}
	if queue := peer.queue.Load(); queue != nil {
		if queue.generation <= generation {
			return queue.Closer
		}
		return nil
	}
	peer.access.Lock()
	defer peer.access.Unlock()
	if !peer.enabled || generation < peer.generation {
		return nil
	}
	if queue := peer.queue.Load(); queue != nil {
		return queue.Closer
	}
	queue := d.options.NewOutboundQueue(func(packets []*buf.Buffer) {
		buf.ReleaseMulti(peer.writeBuffers(packets, nil, generation))
	})
	peer.queue.Store(&outboundQueue{Closer: queue, generation: peer.generation})
	return queue
}

type outboundBatch struct {
	ready      sync.WaitGroup
	session    *keypair
	generation uint64
	counter    uint64
	packets    []*buf.Buffer
}

type inboundBatch struct {
	ready   sync.WaitGroup
	session *keypair
	packets []Datagram
}

func (d *Device[T]) encrypt() {
	for batch := range d.encryption {
		batch.session.seal(batch.packets, batch.counter, d.options.MTU)
		batch.ready.Done()
	}
}

func (d *Device[T]) decrypt() {
	for batch := range d.decryption {
		batch.session.open(batch.packets)
		batch.ready.Done()
	}
}
