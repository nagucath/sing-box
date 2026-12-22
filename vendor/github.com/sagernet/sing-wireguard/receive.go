package wireguard

import (
	"encoding/binary"
	"net/netip"
	"slices"
	"time"

	"github.com/sagernet/sing-wireguard/internal/cookie"
	"github.com/sagernet/sing-wireguard/internal/noise"
	"github.com/sagernet/sing/common/buf"

	"golang.org/x/crypto/chacha20poly1305"
)

func (d *Device[T]) Receive(packets []Datagram) {
	for len(packets) > 0 {
		packet := packets[0]
		data := packet.Buffer.Bytes()
		if len(data) >= HeaderSize+chacha20poly1305.Overhead && binary.LittleEndian.Uint32(data) == typeTransport {
			index := binary.LittleEndian.Uint32(data[4:])
			count := 1
			for count < len(packets) {
				next := packets[count].Buffer.Bytes()
				if len(next) < HeaderSize+chacha20poly1305.Overhead ||
					binary.LittleEndian.Uint32(next) != typeTransport || binary.LittleEndian.Uint32(next[4:]) != index {
					break
				}
				count++
			}
			if peer := d.receiver(index); peer != nil {
				peer.receive(index, packets[:count])
			} else {
				releaseDatagrams(packets[:count])
			}
			packets = packets[count:]
			continue
		}
		packets = packets[1:]
		if isHandshake(data) {
			select {
			case d.handshakes <- packet:
				continue
			default:
			}
		}
		packet.Buffer.Release()
	}
}

func isHandshake(data []byte) bool {
	if len(data) < 4 {
		return false
	}
	switch binary.LittleEndian.Uint32(data) {
	case noise.TypeInitiation, noise.TypeInitiation | noise.RetryMask:
		return len(data) == noise.InitiationSize || len(data) == noise.HybridInitiationSize
	case noise.TypeResponse, noise.TypeResponse | noise.RetryMask:
		return len(data) == noise.ResponseSize || len(data) == noise.HybridResponseSize
	case cookie.TypeReply:
		return len(data) == cookie.ReplySize
	}
	return false
}

func (k *keypair) open(packets []Datagram) {
	var nonce [chacha20poly1305.NonceSize]byte
	for _, datagram := range packets {
		packet := datagram.Buffer
		copy(nonce[4:], packet.Range(8, HeaderSize))
		payload := packet.From(HeaderSize)
		plaintext, err := k.Receive.Open(payload[:0], nonce[:], payload, nil)
		if err != nil {
			packet.Truncate(0)
			continue
		}
		packet.Truncate(HeaderSize + len(plaintext))
	}
}

func releaseDatagrams(packets []Datagram) {
	for _, packet := range packets {
		packet.Buffer.Release()
	}
}

func (p *Peer[T]) receive(index uint32, packets []Datagram) {
	p.receiveAccess.Lock()
	defer p.receiveAccess.Unlock()
	p.access.Lock()
	session := p.session(index)
	enabled := p.enabled
	p.access.Unlock()
	if !enabled || session == nil || time.Since(session.created) >= rejectAfterTime {
		releaseDatagrams(packets)
		return
	}
	if p.inbound == nil {
		queue := make(chan *inboundBatch, queueSize)
		p.inbound = queue
		p.writers.Go(func() { p.deliver(queue) })
	}
	batch := &inboundBatch{session: session, packets: slices.Clone(packets)}
	batch.ready.Add(1)
	p.inbound <- batch
	p.device.decryption <- batch
}

type inboundPackets struct {
	matched   []*buf.Buffer
	unmatched []*buf.Buffer
}

func (p *Peer[T]) deliver(queue <-chan *inboundBatch) {
	var packets inboundPackets
	var failures, unmatchedFailures int
	for batch := range queue {
		batch.ready.Wait()
		writeUnmatched := p.accept(batch, &packets)
		if len(packets.matched) > 0 {
			if err := p.device.options.WriteInbound(p, packets.matched); err != nil || failures != 0 {
				failures = p.logPacketResult("inbound packet delivery", err, failures)
			}
			clear(packets.matched)
			packets.matched = packets.matched[:0]
		}
		if len(packets.unmatched) > 0 {
			if err := writeUnmatched(packets.unmatched); err != nil || unmatchedFailures != 0 {
				unmatchedFailures = p.logPacketResult("unmatched packet delivery", err, unmatchedFailures)
			}
			clear(packets.unmatched)
			packets.unmatched = packets.unmatched[:0]
		}
	}
}

func (p *Peer[T]) accept(batch *inboundBatch, inbound *inboundPackets) func([]*buf.Buffer) error {
	p.access.Lock()
	defer p.access.Unlock()
	session := batch.session
	if !p.enabled || p.session(session.index) != session {
		releaseDatagrams(batch.packets)
		return p.writeUnmatched
	}
	var source Source
	view := p.device.network.Load()
	inbound.matched = slices.Grow(inbound.matched, len(batch.packets))
	for _, datagram := range batch.packets {
		packet := datagram.Buffer
		if packet.IsEmpty() || !session.replay.ValidateCounter(binary.LittleEndian.Uint64(packet.From(8)), rejectAfterMessages) {
			packet.Release()
			continue
		}
		source = datagram.Source
		packet.Advance(HeaderSize)
		address, size := sourceIP(packet.Bytes())
		if size == 0 {
			packet.Release()
			continue
		}
		packet.Truncate(size)
		if owner, _ := view.routes.Lookup(address); owner == p {
			inbound.matched = append(inbound.matched, packet)
		} else if p.writeUnmatched != nil {
			inbound.unmatched = append(inbound.unmatched, packet)
		} else {
			packet.Release()
		}
	}
	if source == nil {
		return p.writeUnmatched
	}

	now := time.Now()
	p.options.Endpoint.Authenticated(source)
	established := session == p.next
	if established {
		p.forgetInitiation()
		p.promote(session)
	}
	p.timers.unanswered = time.Time{}
	if (len(inbound.matched) > 0 || len(inbound.unmatched) > 0) && p.timers.keepalive.IsZero() {
		p.timers.keepalive = now.Add(keepaliveTimeout)
	}
	if session == p.current && session.initiator && now.Sub(session.created) > rejectAfterTime-keepaliveTimeout-rekeyTimeout {
		p.requestHandshake(now)
	}
	p.authenticated(now)
	p.schedule()
	if established {
		p.transmit(nil, false)
	}
	return p.writeUnmatched
}

func sourceIP(packet []byte) (netip.Addr, int) {
	if len(packet) >= 20 && packet[0]>>4 == 4 {
		size := int(binary.BigEndian.Uint16(packet[2:]))
		header := int(packet[0]&15) * 4
		if header >= 20 && header <= size && size <= len(packet) {
			return netip.AddrFrom4([4]byte(packet[12:])), size
		}
	}
	if len(packet) >= 40 && packet[0]>>4 == 6 {
		size := 40 + int(binary.BigEndian.Uint16(packet[4:]))
		if size <= len(packet) {
			return netip.AddrFrom16([16]byte(packet[8:])), size
		}
	}
	return netip.Addr{}, 0
}
