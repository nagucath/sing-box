package tailscale

import (
	"net/netip"
	"slices"
	"sync"

	"github.com/sagernet/sing-tun"
	"github.com/sagernet/sing-tun/gtcpip/header"
)

var (
	_ tun.Port   = (*ViaPingPort)(nil)
	_ tun.Return = (*ViaPingPort)(nil)
)

type ViaPingPort struct {
	upstream     tun.Port
	access       sync.Mutex
	requests     map[uint16]viaPingRequest
	returnAccess sync.Mutex
	returnPaths  []tun.Return
}

type viaPingRequest struct {
	source      netip.Addr
	destination netip.Addr
}

func NewViaPingPort(upstream tun.Port) (*ViaPingPort, error) {
	port := &ViaPingPort{
		upstream: upstream,
		requests: make(map[uint16]viaPingRequest),
	}
	err := upstream.AttachReturn(port)
	if err != nil {
		return nil, err
	}
	return port, nil
}

func (p *ViaPingPort) PortAddresses() (netip.Addr, netip.Addr) {
	return netip.IPv4Unspecified(), netip.IPv6Unspecified()
}

func (p *ViaPingPort) PortMTU() uint32 {
	return 0
}

func (p *ViaPingPort) AttachReturn(returnPath tun.Return) error {
	p.returnAccess.Lock()
	defer p.returnAccess.Unlock()
	if !slices.Contains(p.returnPaths, returnPath) {
		p.returnPaths = append(slices.Clip(p.returnPaths), returnPath)
	}
	return nil
}

func (p *ViaPingPort) DetachReturn(returnPath tun.Return) error {
	p.returnAccess.Lock()
	defer p.returnAccess.Unlock()
	p.returnPaths = slices.DeleteFunc(slices.Clone(p.returnPaths), func(existing tun.Return) bool {
		return existing == returnPath
	})
	return nil
}

func (p *ViaPingPort) WritePackets(packets [][]byte) error {
	requests := make([][]byte, 0, len(packets))
	for _, packet := range packets {
		ipHdr := header.IPv6(packet)
		if header.IPVersion(packet) != header.IPv6Version || !ipHdr.IsValid(len(packet)) ||
			ipHdr.TransportProtocol() != header.ICMPv6ProtocolNumber || ipHdr.PayloadLength() < header.ICMPv6EchoMinimumSize {
			continue
		}
		destination := ipHdr.DestinationAddr()
		target := UnmapVia(destination)
		echo := header.ICMPv6(ipHdr.Payload())
		if target == destination || echo.Type() != header.ICMPv6EchoRequest || echo.Code() != 0 {
			continue
		}
		p.access.Lock()
		p.requests[echo.Ident()] = viaPingRequest{source: ipHdr.SourceAddr(), destination: destination}
		p.access.Unlock()
		request := make([]byte, header.IPv4MinimumSize+len(echo))
		requestHdr := header.IPv4(request)
		requestHdr.Encode(&header.IPv4Fields{
			TotalLength: uint16(len(request)),
			TTL:         ipHdr.HopLimit(),
			Protocol:    uint8(header.ICMPv4ProtocolNumber),
			SrcAddr:     netip.IPv4Unspecified(),
			DstAddr:     target,
		})
		requestHdr.SetChecksum(^requestHdr.CalculateChecksum())
		requestEcho := header.ICMPv4(requestHdr.Payload())
		copy(requestEcho, echo)
		requestEcho.SetType(header.ICMPv4Echo)
		requestEcho.SetChecksum(0)
		requestEcho.SetChecksum(header.ICMPv4Checksum(requestEcho, 0))
		requests = append(requests, request)
	}
	return p.upstream.WritePackets(requests)
}

func (p *ViaPingPort) ReturnHeadroom() int {
	return 0
}

func (p *ViaPingPort) ReturnPackets(packets [][]byte) [][]byte {
	for _, packet := range packets {
		ipHdr := header.IPv4(packet)
		if header.IPVersion(packet) != header.IPv4Version || !ipHdr.IsValid(len(packet)) ||
			ipHdr.TransportProtocol() != header.ICMPv4ProtocolNumber || int(ipHdr.PayloadLength()) < header.ICMPv4MinimumSize {
			continue
		}
		echo := header.ICMPv4(ipHdr.Payload())
		if echo.Type() != header.ICMPv4EchoReply || echo.Code() != 0 {
			continue
		}
		p.access.Lock()
		request, loaded := p.requests[echo.Ident()]
		p.access.Unlock()
		if !loaded || UnmapVia(request.destination) != ipHdr.SourceAddr() {
			continue
		}
		p.returnReply(request, ipHdr.TTL(), echo)
	}
	return nil
}

func (p *ViaPingPort) returnReply(request viaPingRequest, hopLimit uint8, echo header.ICMPv4) {
	p.returnAccess.Lock()
	returnPaths := p.returnPaths
	p.returnAccess.Unlock()
	for _, returnPath := range returnPaths {
		headroom := returnPath.ReturnHeadroom()
		buffer := make([]byte, headroom+header.IPv6MinimumSize+len(echo))
		replyHdr := header.IPv6(buffer[headroom:])
		replyHdr.Encode(&header.IPv6Fields{
			PayloadLength:     uint16(len(echo)),
			TransportProtocol: header.ICMPv6ProtocolNumber,
			HopLimit:          hopLimit,
			SrcAddr:           request.destination,
			DstAddr:           request.source,
		})
		replyEcho := header.ICMPv6(replyHdr.Payload())
		copy(replyEcho, echo)
		replyEcho.SetType(header.ICMPv6EchoReply)
		replyEcho.SetChecksum(0)
		replyEcho.SetChecksum(header.ICMPv6Checksum(header.ICMPv6ChecksumParams{
			Header: replyEcho,
			Src:    replyHdr.SourceAddressSlice(),
			Dst:    replyHdr.DestinationAddressSlice(),
		}))
		if len(returnPath.ReturnPackets([][]byte{buffer})) == 0 {
			return
		}
	}
}

func (p *ViaPingPort) Close() error {
	return p.upstream.DetachReturn(p)
}
