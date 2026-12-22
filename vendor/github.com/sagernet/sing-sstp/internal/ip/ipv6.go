package ip

import (
	"errors"
	"net/netip"
	"slices"
	"time"

	"github.com/sagernet/sing-tun/gtcpip/header"
)

const solicitationInterval = 4 * time.Second

type ipv6Host struct {
	pendingUntil  time.Time
	dnsPending    bool
	local         netip.Addr
	peer          netip.Addr
	mtu           uint32
	next          time.Time
	retry         time.Duration
	addresses     records[netip.Addr]
	dns           records[netip.Addr]
	routes        records[netip.Prefix]
	searchDomains records[string]
	expires       time.Time
	dhcp          dhcp6Client
}

type record[T comparable] struct {
	value     T
	valid     time.Time
	preferred time.Time
}

type records[T comparable] []record[T]

func (r *records[T]) set(value T, now time.Time, valid, preferred time.Duration) {
	index := slices.IndexFunc(*r, func(entry record[T]) bool {
		return entry.value == value
	})
	if valid == 0 {
		if index >= 0 {
			*r = slices.Delete(*r, index, index+1)
		}
		return
	}
	entry := record[T]{value: value, valid: now.Add(valid)}
	if preferred > 0 {
		entry.preferred = now.Add(preferred)
	}
	if index < 0 {
		*r = append(*r, entry)
	} else {
		(*r)[index] = entry
	}
}

func (r records[T]) deadline(next time.Time) time.Time {
	for _, entry := range r {
		next = earlier(next, entry.valid)
		next = earlier(next, entry.preferred)
	}
	return next
}

func (r *records[T]) expire(now time.Time) {
	*r = slices.DeleteFunc(*r, func(entry record[T]) bool {
		return !entry.valid.After(now)
	})
	for i := range *r {
		if !(*r)[i].preferred.After(now) {
			(*r)[i].preferred = time.Time{}
		}
	}
}

func (h *ipv6Host) deadline() time.Time {
	return earlier(earlier(h.next, h.dhcp.next), earlier(h.expires, h.pendingUntil))
}

func (h *ipv6Host) updateExpiry() {
	next := h.addresses.deadline(time.Time{})
	next = h.dhcp.addresses.deadline(next)
	next = h.dns.deadline(next)
	next = h.routes.deadline(next)
	h.expires = h.searchDomains.deadline(next)
}

func (h *ipv6Host) tick(now time.Time) []byte {
	if !h.pendingUntil.After(now) {
		h.pendingUntil = time.Time{}
	}
	if !h.expires.IsZero() && !h.expires.After(now) {
		hadAddress := len(h.addresses) > 0
		h.addresses.expire(now)
		if hadAddress && len(h.addresses) == 0 {
			h.next, h.retry = now, 0
		}
		h.dhcp.expire(now)
		h.dns.expire(now)
		h.routes.expire(now)
		h.searchDomains.expire(now)
		h.updateExpiry()
	}
	if !h.dhcp.next.IsZero() && !h.dhcp.next.After(now) {
		h.dnsPending = false
		return h.dhcp.tick(h.local, now)
	}
	if h.next.IsZero() || h.next.After(now) {
		return nil
	}
	if h.retry == 0 {
		h.retry = solicitationInterval
	} else {
		h.dnsPending = false
		h.retry = min(h.retry*2, time.Hour)
	}
	h.next = now.Add(h.retry)
	packet := make(header.IPv6, header.IPv6MinimumSize+header.ICMPv6RouterSolicitMinimumSize)
	header.ICMPv6(packet[header.IPv6MinimumSize:]).SetType(header.ICMPv6RouterSolicit)
	packet.EncodeNDP(h.local, netip.IPv6LinkLocalAllRouters())
	return packet
}

func (h *ipv6Host) configure(config *Configuration) {
	config.MTU = h.mtu
	config.IPv6Pending = !h.pendingUntil.IsZero()
	config.DNSPending = config.DNSPending || h.dnsPending
	for _, deprecated := range []bool{false, true} {
		for _, group := range []records[netip.Addr]{h.addresses, h.dhcp.addresses} {
			for _, address := range group {
				if address.preferred.IsZero() != deprecated {
					continue
				}
				prefix := netip.PrefixFrom(address.value, 128)
				if !slices.Contains(config.Addresses, prefix) {
					config.Addresses = append(config.Addresses, prefix)
				}
			}
		}
	}
	for _, resolver := range h.dns {
		config.DNS = append(config.DNS, resolver.value)
	}
	for _, address := range h.dhcp.dns {
		if !slices.Contains(config.DNS, address) {
			config.DNS = append(config.DNS, address)
		}
	}
	for _, domain := range h.searchDomains {
		config.SearchDomains = appendDomains(config.SearchDomains, domain.value)
	}
	config.SearchDomains = appendDomains(config.SearchDomains, h.dhcp.searchDomains...)
	for _, route := range h.routes {
		config.Routes = append(config.Routes, route.value)
	}
}

func (h *ipv6Host) handle(packet header.IPv6, now time.Time, linkMTU uint32) ([]byte, bool) {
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
		case header.ICMPv6RouterAdvert:
			if len(message) < header.ICMPv6RouterAdvertMinimumSize || !src.IsLinkLocalUnicast() {
				return nil, true
			}
			return h.advertisement(message.MessageBody(), now, linkMTU), true
		case header.ICMPv6NeighborSolicit:
			if len(message) >= header.ICMPv6NeighborSolicitMinimumSize {
				target := header.NDPNeighborSolicit(message.MessageBody()).TargetAddr()
				matches := func(address record[netip.Addr]) bool { return address.value == target }
				if target == h.local || slices.ContainsFunc(h.dhcp.addresses, matches) || slices.ContainsFunc(h.addresses, matches) {
					return neighborAdvertise(target, src, false), true
				}
			}
			return nil, true
		case header.ICMPv6RouterSolicit, header.ICMPv6NeighborAdvert:
			return nil, true
		}
	case header.UDPProtocolNumber:
		payload := udpPayload(packet.Payload(), dhcp6ServerPort, dhcp6ClientPort)
		if payload != nil {
			reply := h.dhcp.handle(h.local, payload, now)
			h.updateExpiry()
			if len(h.dhcp.addresses) != 0 || h.dhcp.unavailable {
				h.pendingUntil = time.Time{}
			}
			if h.dhcp.request == nil || h.dhcp.unavailable {
				h.dnsPending = false
			}
			return reply, true
		}
	}
	return nil, false
}

func (h *ipv6Host) advertisement(advert header.NDPRouterAdvert, now time.Time, linkMTU uint32) []byte {
	defer h.updateExpiry()
	options, _ := advert.Options().Iter(false)
	for {
		option, done, err := options.Next()
		if err != nil {
			if errors.Is(err, header.ErrNDPOptMalformedBody) {
				continue
			}
			return nil
		}
		if done {
			break
		}
		switch option := option.(type) {
		case header.NDPPrefixInformation:
			prefix := option.NetipPrefix()
			if !prefix.Addr().IsGlobalUnicast() {
				continue
			}
			valid, preferred := option.ValidLifetime(), option.PreferredLifetime()
			if option.OnLinkFlag() {
				h.routes.set(prefix, now, valid, 0)
			}
			if prefix.Bits() == 64 && option.AutonomousAddressConfigurationFlag() && preferred <= valid {
				h.addresses.set(slaac(prefix.Addr(), h.local), now, valid, preferred)
			}
		case header.NDPMTUOption:
			if mtu := uint32(option); mtu >= header.IPv6MinimumMTU && mtu <= linkMTU {
				h.mtu = mtu
			}
		case header.NDPRouteInformation:
			h.routes.set(option.NetipPrefix(), now, option.RouteLifetime(), 0)
		case header.NDPDNSSearchList:
			domains, _ := option.DomainNames()
			for _, domain := range domains {
				h.searchDomains.set(domain, now, option.Lifetime(), 0)
			}
		case header.NDPRecursiveDNSServer:
			addresses, _ := option.Addresses()
			for _, address := range addresses {
				h.dns.set(netip.AddrFrom16(address.As16()), now, option.Lifetime(), 0)
			}
		}
	}
	h.next = time.Time{}
	managed := advert.ManagedAddrConfFlag()
	if len(h.addresses) > 0 || !managed {
		h.pendingUntil = time.Time{}
	}
	if managed || advert.OtherConfFlag() {
		return h.dhcp.start(h.local, managed, now)
	}
	h.dnsPending = false
	return nil
}
