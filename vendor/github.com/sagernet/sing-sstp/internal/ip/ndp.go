package ip

import (
	"net/netip"
	"time"

	"github.com/sagernet/sing-tun/gtcpip/header"
	"github.com/sagernet/sing/common"
)

const (
	advertisementInterval = 10 * time.Minute
	routerLifetime        = 30 * time.Minute
	validLifetime         = 30 * 24 * time.Hour
	preferredLifetime     = 7 * 24 * time.Hour
)

func ndpMessage(packet header.IPv6) header.ICMPv6 {
	message := header.ICMPv6(packet.Payload())
	if packet.HopLimit() != header.NDPHopLimit || len(message) < header.ICMPv6MinimumSize || message.Code() != header.ICMPv6UnusedCode {
		return nil
	}
	return message
}

func neighborAdvertise(target, destination netip.Addr, router bool) []byte {
	solicited := !destination.IsUnspecified()
	if !solicited {
		destination = netip.IPv6LinkLocalAllNodes()
	}
	packet := make(header.IPv6, header.IPv6MinimumSize+header.ICMPv6NeighborAdvertMinimumSize)
	message := header.ICMPv6(packet[header.IPv6MinimumSize:])
	message.SetType(header.ICMPv6NeighborAdvert)
	advert := header.NDPNeighborAdvert(message.MessageBody())
	advert.SetRouterFlag(router)
	advert.SetSolicitedFlag(solicited)
	advert.SetOverrideFlag(true)
	advert.SetTargetAddr(target)
	packet.EncodeNDP(target, destination)
	return packet
}

func (r *router) handleIPv6(packet header.IPv6, now time.Time) ([]byte, bool) {
	if !packet.IsValid(len(packet)) {
		return nil, false
	}
	switch packet.TransportProtocol() {
	case header.ICMPv6ProtocolNumber:
		message := ndpMessage(packet)
		if message == nil {
			return nil, false
		}
		src := packet.SourceAddr()
		switch message.Type() {
		case header.ICMPv6RouterSolicit:
			if src.IsUnspecified() {
				src = netip.IPv6LinkLocalAllNodes()
			}
			r.advertise(src)
			return r.nextAdvertisement(now), true
		case header.ICMPv6NeighborSolicit:
			if len(message) >= header.ICMPv6NeighborSolicitMinimumSize {
				target := header.NDPNeighborSolicit(message.MessageBody()).TargetAddr()
				if target == r.local6 || target == r.lease.Local6 {
					return neighborAdvertise(target, src, true), true
				}
			}
			return nil, true
		case header.ICMPv6NeighborAdvert, header.ICMPv6RouterAdvert:
			return nil, true
		}
	case header.UDPProtocolNumber:
		payload := udpPayload(packet.Payload(), dhcp6ClientPort, dhcp6ServerPort)
		if payload != nil {
			return r.handleDHCP6(packet.SourceAddr(), payload), true
		}
	}
	return nil, false
}

func (r *router) advertise(destination netip.Addr) {
	dns := common.Filter(r.dns, netip.Addr.Is6)
	other := len(dns) > 0 || len(r.searchDomains) > 0
	limit := int(r.mtu) - header.IPv6MinimumSize - header.ICMPv6RouterAdvertMinimumSize
	options := header.NDPOptionsSerializer{header.NDPMTUOption(r.mtu)}
	length := options.Length()
	flush := func() {
		packet := make(header.IPv6, header.IPv6MinimumSize+header.ICMPv6RouterAdvertMinimumSize+length)
		message := header.ICMPv6(packet[header.IPv6MinimumSize:])
		message.SetType(header.ICMPv6RouterAdvert)
		advert := header.NDPRouterAdvert(message.MessageBody())
		advert.SetCurrHopLimit(64)
		advert.SetManagedAddrConfFlag(!r.slaac.IsValid())
		advert.SetOtherConfFlag(other)
		advert.SetRouterLifetime(routerLifetime)
		advert.Options().Serialize(options)
		packet.EncodeNDP(r.local6, destination)
		r.pending = append(r.pending, packet)
		options = options[:0]
		length = 0
	}
	add := func(option header.NDPOption) {
		size := header.NDPOptionLength(option)
		if length+size > limit {
			flush()
		}
		options = append(options, option)
		length += size
	}
	if r.slaac.IsValid() {
		prefix := netip.PrefixFrom(r.slaac, 64)
		add(header.NewNDPPrefixInformation(prefix, false, true, validLifetime, preferredLifetime))
	}
	maxOption := min(limit, header.NDPOptionMaxLength) &^ (header.NDPOptionLengthUnit - 1)
	for len(dns) > 0 {
		count := min(len(dns), (maxOption-header.NDPRecursiveDNSServerHeaderSize)/header.IPv6AddressSize)
		add(header.NewNDPRecursiveDNSServer(dns[:count], routerLifetime))
		dns = dns[count:]
	}
	for domains := r.searchDomains; len(domains) > 0; {
		size, count := header.NDPDNSSearchListHeaderSize, 0
		for _, domain := range domains {
			size += len(domain) + 2
			if size > maxOption {
				break
			}
			count++
		}
		if count == 0 {
			domains = domains[1:]
			continue
		}
		add(header.NewNDPDNSSearchList(domains[:count], routerLifetime))
		domains = domains[count:]
	}
	for _, route := range r.routes {
		if route.Addr().Is6() {
			add(header.NewNDPRouteInformation(route, header.MediumRoutePreference, routerLifetime))
		}
	}
	flush()
}

func (r *router) nextAdvertisement(now time.Time) []byte {
	packet := r.pending[0]
	r.pending = r.pending[1:]
	if len(r.pending) == 0 {
		r.pending = nil
		r.next = now.Add(advertisementInterval)
	} else {
		r.next = now
	}
	return packet
}
