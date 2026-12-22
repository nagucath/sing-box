package ip

import (
	"net/netip"

	"github.com/sagernet/sing-tun/gtcpip/header"
)

func udpPacket(src, dst netip.Addr, srcPort, dstPort uint16, payload []byte) []byte {
	size := header.UDPMinimumSize + len(payload)
	var packet []byte
	var udp header.UDP
	if src.Is4() {
		ip := make(header.IPv4, header.IPv4MinimumSize+size)
		ip.Encode(&header.IPv4Fields{
			TotalLength: uint16(len(ip)),
			TTL:         64,
			Protocol:    uint8(header.UDPProtocolNumber),
			SrcAddr:     src,
			DstAddr:     dst,
		})
		ip.SetChecksum(^ip.CalculateChecksum())
		packet, udp = ip, ip.Payload()
	} else {
		ip := make(header.IPv6, header.IPv6MinimumSize+size)
		ip.Encode(&header.IPv6Fields{
			PayloadLength:     uint16(size),
			TransportProtocol: header.UDPProtocolNumber,
			HopLimit:          1,
			SrcAddr:           src,
			DstAddr:           dst,
		})
		packet, udp = ip, ip.Payload()
	}
	udp.Encode(&header.UDPFields{SrcPort: srcPort, DstPort: dstPort, Length: uint16(size)})
	copy(udp.Payload(), payload)
	udp.SetChecksumFromPayload(src.AsSlice(), dst.AsSlice())
	return packet
}

func udpPayload(udp header.UDP, srcPort, dstPort uint16) []byte {
	if !udp.IsValid(len(udp)) || udp.SourcePort() != srcPort || udp.DestinationPort() != dstPort {
		return nil
	}
	return udp[:udp.Length()].Payload()
}
