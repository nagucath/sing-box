package wireguard

import (
	"encoding/binary"
	"net/netip"
	"slices"
	"time"

	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/buf"

	"golang.org/x/crypto/chacha20poly1305"
)

const (
	typeTransport      = 4
	maxStagedPerPeer   = 128
	maxStagedPerDevice = 1024
)

func (d *Device[T]) FrontHeadroom() int {
	return d.options.FrontHeadroom + HeaderSize
}

func (d *Device[T]) RearHeadroom() int {
	return d.options.RearHeadroom + Tailroom
}

func (d *Device[T]) NewPacket(size int) *buf.Buffer {
	packet := buf.NewSize(d.FrontHeadroom() + size + d.RearHeadroom())
	packet.Resize(d.FrontHeadroom(), 0)
	return packet
}

func (d *Device[T]) WritePackets(packets [][]byte) (unmatched []*buf.Buffer) {
	buffers := make([]*buf.Buffer, len(packets))
	for i, packet := range packets {
		buffer := d.NewPacket(len(packet))
		common.Must1(buffer.Write(packet))
		buffers[i] = buffer
	}
	return d.WriteBuffers(buffers)
}

func (d *Device[T]) WriteBuffers(packets []*buf.Buffer) (unmatched []*buf.Buffer) {
	view := d.network.Load()
	var previous *Peer[T]
	start := 0
	for i, packet := range packets {
		data := packet.Bytes()
		var address netip.Addr
		switch {
		case len(data) >= 20 && data[0]>>4 == 4:
			address = netip.AddrFrom4([4]byte(data[16:]))
		case len(data) >= 40 && data[0]>>4 == 6:
			address = netip.AddrFrom16([16]byte(data[24:]))
		default:
			packet.Release()
		}
		var target *Peer[T]
		if address.IsValid() {
			target, _ = view.routes.Lookup(address)
		}
		if previous != target {
			if previous != nil {
				unmatched = previous.writeBuffers(packets[start:i], unmatched, view.generation)
			}
			previous, start = target, i
		}
		if target == nil && address.IsValid() {
			unmatched = append(unmatched, packet)
		}
	}
	if previous != nil {
		unmatched = previous.writeBuffers(packets[start:], unmatched, view.generation)
	}
	return
}

func (p *Peer[T]) WriteBuffers(packets []*buf.Buffer) []*buf.Buffer {
	return p.writeBuffers(packets, nil, p.device.network.Load().generation)
}

func (p *Peer[T]) resetOutbound(generation uint64) {
	p.generation = generation
	if queue := p.queue.Swap(nil); queue != nil {
		queue.Close()
	}
	buf.ReleaseMulti(p.takeStaged())
	p.space.Broadcast()
}

func (p *Peer[T]) writeBuffers(packets, unmatched []*buf.Buffer, generation uint64) []*buf.Buffer {
	p.access.Lock()
	defer p.access.Unlock()
	session := p.current
	for {
		if !p.enabled || generation < p.generation || session != p.current {
			buf.ReleaseMulti(packets)
			return unmatched
		}
		if session == nil || p.queued < maxQueuedPackets {
			break
		}
		p.space.Wait()
	}
	if prepare := p.device.options.PrepareOutbound; prepare != nil {
		accepted := packets[:0]
		for _, packet := range packets {
			switch prepare(p, packet) {
			case Send:
				accepted = append(accepted, packet)
			case Unmatched:
				unmatched = append(unmatched, packet)
			case Drop:
				packet.Release()
			}
		}
		packets = accepted
	}
	if len(packets) != 0 {
		p.transmit(packets, false)
	}
	return unmatched
}

func (p *Peer[T]) stage(packets []*buf.Buffer) {
	total := p.device.staged.Add(int32(len(packets)))
	if len(p.staged) == 0 {
		p.staged = slices.Clone(packets)
	} else {
		p.staged = append(p.staged, packets...)
	}
	excess := max(len(p.staged)-maxStagedPerPeer, min(len(packets), int(total)-maxStagedPerDevice))
	if excess > 0 {
		p.device.staged.Add(-int32(excess))
		buf.ReleaseMulti(p.staged[:excess])
		p.staged = slices.Delete(p.staged, 0, excess)
	}
}

func (p *Peer[T]) takeStaged() []*buf.Buffer {
	packets := p.staged
	p.staged = nil
	p.device.staged.Add(-int32(len(packets)))
	return packets
}

func (p *Peer[T]) transmit(packets []*buf.Buffer, keepalive bool) {
	if len(packets) == 0 && (!p.enabled || p.queued >= maxQueuedPackets) {
		return
	}
	now := time.Now()
	session := p.current
	if session == nil || now.Sub(session.created) >= rejectAfterTime ||
		session.counter+uint64(len(p.staged)+len(packets)) >= rejectAfterMessages {
		p.stage(packets)
		p.requestHandshake(now)
		return
	}
	if len(p.staged) > 0 {
		packets = append(p.takeStaged(), packets...)
	} else {
		packets = slices.Clone(packets)
	}
	if len(packets) == 0 {
		if !keepalive {
			return
		}
		packets = []*buf.Buffer{p.device.NewPacket(0)}
	} else if p.timers.unanswered.IsZero() {
		p.timers.unanswered = now.Add(keepaliveTimeout + rekeyTimeout)
	}
	batch := &outboundBatch{session: session, generation: p.generation, counter: session.counter, packets: packets}
	session.counter += uint64(len(packets))
	if session.counter >= rekeyAfterMessages || session.initiator && now.Sub(session.created) >= rekeyAfterTime {
		p.requestHandshake(now)
	}
	p.timers.keepalive = time.Time{}
	p.authenticated(now)
	p.schedule()

	if p.outbound == nil {
		queue := make(chan *outboundBatch, maxQueuedPackets)
		p.outbound = queue
		p.writers.Go(func() { p.send(queue) })
	}
	p.queued += len(packets)
	batch.ready.Add(1)
	p.outbound <- batch
	p.device.encryption <- batch
}

func (p *Peer[T]) send(queue <-chan *outboundBatch) {
	var failures int
	for batch := range queue {
		batch.ready.Wait()
		p.access.Lock()
		target := p.options.Endpoint
		valid := p.enabled && batch.generation == p.generation && p.session(batch.session.index) == batch.session
		p.access.Unlock()

		if valid {
			err := target.Send(batch.packets)
			if err != nil || failures != 0 {
				failures = p.logPacketResult("data transmission", err, failures)
			}
		} else {
			buf.ReleaseMulti(batch.packets)
		}
		p.access.Lock()
		full := p.queued >= maxQueuedPackets
		p.queued -= len(batch.packets)
		if full && p.queued < maxQueuedPackets {
			if len(p.staged) != 0 && p.current != nil {
				p.transmit(nil, false)
			}
			p.space.Broadcast()
		}
		p.access.Unlock()
	}
}

func (k *keypair) seal(packets []*buf.Buffer, counter uint64, mtu int) {
	var nonce [chacha20poly1305.NonceSize]byte
	for _, packet := range packets {
		size := packet.Len()
		padding := min((-size)&15, max(0, mtu-size))
		header := packet.ExtendHeader(HeaderSize)
		binary.LittleEndian.PutUint32(header, typeTransport)
		binary.LittleEndian.PutUint32(header[4:], k.RemoteIndex)
		binary.LittleEndian.PutUint64(header[8:], counter)
		clear(packet.Extend(padding))
		plaintext := packet.From(HeaderSize)
		packet.Extend(chacha20poly1305.Overhead)
		binary.LittleEndian.PutUint64(nonce[4:], counter)
		k.Send.Seal(plaintext[:0], nonce[:], plaintext, nil)
		counter++
	}
}
