package sstp

import (
	"context"
	"net"
	"slices"
	"sync"

	"github.com/sagernet/sing-sstp/internal/ppp"
	"github.com/sagernet/sing-sstp/internal/wire"
	"github.com/sagernet/sing-tun/gtcpip/header"
	"github.com/sagernet/sing/common/buf"
)

type PacketRejectReason uint8

const (
	PacketRejectNoRoute PacketRejectReason = iota
	PacketRejectTooBig
)

type RejectedPacket struct {
	Packet []byte
	Reason PacketRejectReason
	MTU    uint32
}

type packetReader struct {
	ctx      context.Context
	packets  chan *buf.Buffer
	headroom func() int
}

func newPacketReader(ctx context.Context, headroom func() int) packetReader {
	if headroom == nil {
		headroom = func() int { return 0 }
	}
	return packetReader{ctx: ctx, packets: make(chan *buf.Buffer, 64), headroom: headroom}
}

func (r *packetReader) ReadDataPackets(ctx context.Context) ([]*buf.Buffer, error) {
	var packet *buf.Buffer
	select {
	case packet = <-r.packets:
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-r.ctx.Done():
		return nil, net.ErrClosed
	}
	packets := make([]*buf.Buffer, 1, 1+len(r.packets))
	packets[0] = packet
	for len(packets) < cap(packets) {
		select {
		case packet = <-r.packets:
			packets = append(packets, packet)
		default:
			return packets, nil
		}
	}
	return packets, nil
}

func (r *packetReader) drain() {
	for {
		select {
		case packet := <-r.packets:
			packet.Release()
		default:
			return
		}
	}
}

func packetBuffer(packet []byte) *buf.Buffer {
	buffer := buf.NewSize(PacketHeadroom + len(packet))
	buffer.Resize(PacketHeadroom, len(packet))
	copy(buffer.Bytes(), packet)
	return buffer
}

type packetWriter struct {
	conn    *wire.Conn
	access  sync.Mutex
	framing ppp.Framing
	mppe    *ppp.MPPE
	mtu     uint32
	ipv4    bool
	ipv6    bool
}

func (w *packetWriter) configure(link *ppp.Link, config ppp.Configuration) {
	w.access.Lock()
	defer w.access.Unlock()
	w.framing = link.Framing()
	w.mppe = link.MPPE()
	w.mtu = config.MTU
	w.ipv4 = config.Local4.IsValid()
	w.ipv6 = config.Local6.IsValid()
}

func (w *packetWriter) write(packets []*buf.Buffer) ([]RejectedPacket, error) {
	w.access.Lock()
	defer w.access.Unlock()
	var rejected []RejectedPacket
	batch := packets[:0]
	for _, packet := range packets {
		_, destination := header.IPAddresses(packet.Bytes())
		var protocol uint16
		switch {
		case destination.Is4() && w.ipv4:
			protocol = ppp.IPv4
		case destination.Is6() && w.ipv6:
			protocol = ppp.IPv6
		default:
			rejected = append(rejected, RejectedPacket{Packet: slices.Clone(packet.Bytes()), Reason: PacketRejectNoRoute})
			packet.Release()
			continue
		}
		if packet.Len() > int(w.mtu) {
			rejected = append(rejected, RejectedPacket{Packet: slices.Clone(packet.Bytes()), Reason: PacketRejectTooBig, MTU: w.mtu})
			packet.Release()
			continue
		}
		if w.mppe != nil {
			w.mppe.Encrypt(protocol, packet)
			protocol = ppp.Compressed
		}
		frameHeader := w.framing.Header(protocol)
		copy(packet.ExtendHeader(len(frameHeader)), frameHeader)
		batch = append(batch, packet)
	}
	if len(batch) == 0 {
		return rejected, nil
	}
	err := w.conn.WriteDataBatch(batch)
	if err != nil {
		w.conn.Close()
	}
	return rejected, err
}
