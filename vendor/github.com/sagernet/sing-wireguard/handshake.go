package wireguard

import (
	"bytes"
	"encoding/binary"
	"time"

	"github.com/sagernet/sing-wireguard/internal/cookie"
	"github.com/sagernet/sing-wireguard/internal/noise"
	"github.com/sagernet/sing/common/buf"
	E "github.com/sagernet/sing/common/exceptions"
)

func (d *Device[T]) runHandshakes() {
	var busyUntil time.Time
	for packet := range d.handshakes {
		now := time.Now()
		if len(d.handshakes) >= cap(d.handshakes)/8 {
			busyUntil = now.Add(time.Second)
		}
		d.handshake(packet.Source, packet.Buffer.Bytes(), now.Before(busyUntil))
		packet.Buffer.Release()
	}
}

func (d *Device[T]) handshake(source Source, packet []byte, underLoad bool) {
	kind := binary.LittleEndian.Uint32(packet)
	if kind == cookie.TypeReply {
		index := binary.LittleEndian.Uint32(packet[4:])
		if peer := d.receiver(index); peer != nil {
			peer.access.Lock()
			peer.cookies.ConsumeReply(packet)
			peer.access.Unlock()
		}
		return
	}
	var sender []byte
	if underLoad {
		sender = source.Identity()
	}
	accepted, reply := d.cookies.Check(packet, sender, underLoad)
	if !accepted {
		if reply != nil {
			if err := source.Reply(d.handshakeBuffer(reply)); err != nil {
				d.options.Logger.Debug(E.Cause(err, "send WireGuard cookie reply"))
			}
		}
		return
	}
	switch kind &^ noise.RetryMask {
	case noise.TypeInitiation:
		var peer *Peer[T]
		request, err := d.identity.Accept(packet, func(publicKey [32]byte) ([32]byte, bool) {
			peer = d.Peer(publicKey)
			if peer == nil {
				return [32]byte{}, false
			}
			peer.access.Lock()
			defer peer.access.Unlock()
			return peer.shared, peer.enabled
		})
		if err != nil {
			return
		}
		peer.respond(source, request, kind&noise.RetryMask != 0)
	case noise.TypeResponse:
		index := binary.LittleEndian.Uint32(packet[8:])
		if peer := d.receiver(index); peer != nil {
			peer.finish(source, index, packet)
		}
	}
}

func (d *Device[T]) handshakeBuffer(packet []byte) *buf.Buffer {
	if d.options.FrontHeadroom == 0 && d.options.RearHeadroom == 0 {
		return buf.As(packet)
	}
	buffer := buf.NewSize(d.options.FrontHeadroom + len(packet) + d.options.RearHeadroom)
	buffer.Resize(d.options.FrontHeadroom, 0)
	buffer.Write(packet)
	return buffer
}

func (p *Peer[T]) initiate(now time.Time) []byte {
	index := p.device.newIndex(p)
	state, packet, err := p.device.identity.Initiate(p.publicKey, p.shared, index, noise.Timestamp(now), p.options.Hybrid)
	if err != nil {
		p.device.deleteIndex(index)
		p.device.options.Logger.Error(E.Cause(err, p, ": initiate handshake"))
		return nil
	}
	if p.initiation != nil {
		p.device.options.Logger.Debug(p, ": retrying handshake")
		if p.options.Hybrid {
			binary.LittleEndian.PutUint32(packet, noise.TypeInitiation|noise.RetryMask)
		}
		p.device.deleteIndex(p.initiation.index)
	} else if p.active(now) {
		p.device.options.Logger.Trace(p, ": initiating rekey")
	} else {
		p.device.options.Logger.Debug(p, ": initiating handshake")
	}
	p.initiation = &initiation{index: index, state: state}
	p.lastInitiated = now
	p.cookies.AddMACs(packet)
	p.timers.keepalive = time.Time{}
	p.authenticated(now)
	return packet
}

func (p *Peer[T]) respond(source Source, request *noise.Request, retry bool) {
	p.access.Lock()
	now := time.Now()
	if !p.enabled || request.Hybrid != p.options.Hybrid ||
		bytes.Compare(request.Timestamp[:], p.lastTimestamp[:]) <= 0 || now.Sub(p.lastAccepted) < time.Second/50 {
		p.access.Unlock()
		return
	}
	index := p.device.newIndex(p)
	packet, keys, err := request.Respond(index, p.options.PreSharedKey)
	if err != nil {
		p.device.deleteIndex(index)
		p.access.Unlock()
		p.device.options.Logger.Error(E.Cause(err, p, ": create handshake response"))
		return
	}
	if p.active(now) {
		p.device.options.Logger.Trace(p, ": responding to rekey")
	} else {
		p.device.options.Logger.Debug(p, ": responding to handshake")
	}
	p.lastTimestamp = request.Timestamp
	p.lastAccepted = now
	endpoint := p.options.Endpoint
	endpoint.Authenticated(source)
	p.discard(p.next)
	p.next = &keypair{Keys: keys, index: index, created: now.Round(0)}
	p.timers.erase = now.Add(3 * rejectAfterTime)
	p.timers.keepalive = time.Time{}
	p.timers.unanswered = time.Time{}
	if request.Hybrid && retry {
		binary.LittleEndian.PutUint32(packet, noise.TypeResponse|noise.RetryMask)
	}
	p.cookies.AddMACs(packet)
	p.authenticated(now)
	p.schedule()
	p.writers.Add(1)
	p.access.Unlock()
	defer p.writers.Done()
	if err := endpoint.Send([]*buf.Buffer{p.device.handshakeBuffer(packet)}); err != nil && !E.IsClosedOrCanceled(err) {
		p.device.options.Logger.Warn(E.Cause(err, p, ": send handshake response"))
	}
}

func (p *Peer[T]) finish(source Source, index uint32, packet []byte) {
	p.access.Lock()
	if p.initiation == nil || p.initiation.index != index {
		p.access.Unlock()
		return
	}
	keys, err := p.initiation.state.Finish(packet, p.options.PreSharedKey)
	if err != nil {
		p.access.Unlock()
		return
	}
	now := time.Now()
	p.initiation = nil
	p.options.Endpoint.Authenticated(source)
	p.promote(&keypair{Keys: keys, index: index, created: now.Round(0), initiator: true})
	p.timers.erase = now.Add(3 * rejectAfterTime)
	p.authenticated(now)
	p.transmit(nil, true)
	p.access.Unlock()
}
