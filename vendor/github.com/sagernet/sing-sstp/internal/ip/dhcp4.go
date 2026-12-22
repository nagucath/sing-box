package ip

import (
	"net"
	"net/netip"
	"time"

	"github.com/sagernet/sing-tun/gtcpip/header"
	"github.com/sagernet/sing/common"

	"github.com/insomniacslk/dhcp/dhcpv4"
	"github.com/insomniacslk/dhcp/iana"
	"github.com/insomniacslk/dhcp/rfc1035label"
)

const (
	dhcp4ServerPort = 67
	dhcp4ClientPort = 68
	microsoftRoutes = dhcpv4.GenericOptionCode(249)
)

type dhcp4Client struct {
	local         netip.Addr
	request       *dhcpv4.DHCPv4
	next          time.Time
	started       time.Time
	attempts      int
	dns           []netip.Addr
	routes        []netip.Prefix
	searchDomains []string
}

func (c *dhcp4Client) start(mtu uint32, now time.Time) {
	c.request = common.Must1(dhcpv4.NewInform(nil, c.local.AsSlice(),
		dhcpv4.WithHWType(iana.HWTypePureIP),
		dhcpv4.WithOption(dhcpv4.OptClientIdentifier(append([]byte{0}, c.local.AsSlice()...))),
		dhcpv4.WithOption(dhcpv4.OptMaxMessageSize(uint16(max(header.IPv4MinimumProcessableDatagramSize, mtu)))),
		dhcpv4.WithRequestedOptions(
			dhcpv4.OptionClasslessStaticRoute, microsoftRoutes,
			dhcpv4.OptionDomainNameServer,
			dhcpv4.OptionDomainName, dhcpv4.OptionDNSDomainSearchList,
		),
	))
	c.started, c.next = now, now
}

func (c *dhcp4Client) tick(now time.Time) []byte {
	retry := time.Second << c.attempts
	if retry > 32*time.Second {
		c.next = time.Time{}
		c.request = nil
		return nil
	}
	c.request.NumSeconds = uint16(now.Sub(c.started) / time.Second)
	c.next = now.Add(retry)
	c.attempts++
	return udpPacket(c.local, netip.AddrFrom4(header.IPv4Broadcast.As4()), dhcp4ClientPort, dhcp4ServerPort, c.request.ToBytes())
}

func dhcp4Message(packet []byte, srcPort, dstPort uint16) *dhcpv4.DHCPv4 {
	ip := header.IPv4(packet)
	if !ip.IsValid(len(ip)) || ip.TransportProtocol() != header.UDPProtocolNumber || ip.IsFragment() {
		return nil
	}
	payload := udpPayload(ip.Payload(), srcPort, dstPort)
	if payload == nil {
		return nil
	}
	message, err := dhcpv4.FromBytes(payload)
	if err != nil {
		return nil
	}
	return message
}

func (c *dhcp4Client) handle(packet []byte) bool {
	reply := dhcp4Message(packet, dhcp4ServerPort, dhcp4ClientPort)
	if reply == nil || reply.TransactionID != c.request.TransactionID || reply.MessageType() != dhcpv4.MessageTypeAck {
		return false
	}
	c.request = nil
	c.next = time.Time{}
	c.dns = common.Map(reply.DNS(), func(address net.IP) netip.Addr {
		return netip.AddrFrom4([4]byte(address.To4()))
	})
	if search := reply.DomainSearch(); search != nil {
		c.searchDomains = appendDomains(nil, search.Labels...)
	} else {
		c.searchDomains = appendDomains(nil, reply.DomainName())
	}
	routes := reply.ClasslessStaticRoute()
	if len(routes) == 0 {
		var microsoft dhcpv4.Routes
		if err := microsoft.FromBytes(reply.Options.Get(microsoftRoutes)); err == nil {
			routes = microsoft
		}
	}
	c.routes = common.Map(routes, func(route *dhcpv4.Route) netip.Prefix {
		bits, _ := route.Dest.Mask.Size()
		return netip.PrefixFrom(netip.AddrFrom4([4]byte(route.Dest.IP.To4())), bits).Masked()
	})
	return true
}

func (r *router) handleDHCP4(packet []byte) ([]byte, bool) {
	request := dhcp4Message(packet, dhcp4ClientPort, dhcp4ServerPort)
	if request == nil || request.MessageType() != dhcpv4.MessageTypeInform {
		return nil, false
	}
	reply := common.Must1(dhcpv4.NewReplyFromRequest(request,
		dhcpv4.WithMessageType(dhcpv4.MessageTypeAck),
		dhcpv4.WithOption(dhcpv4.OptServerIdentifier(r.local4.AsSlice())),
		dhcpv4.WithClientIP(request.ClientIPAddr),
	))
	maxSize := int(r.mtu)
	if requested, err := request.MaxMessageSize(); err == nil && requested >= header.IPv4MinimumProcessableDatagramSize {
		maxSize = min(maxSize, int(requested))
	}
	const dhcpHeader = 236 + 4 + 1
	available := maxSize - header.IPv4MinimumSize - header.UDPMinimumSize - dhcpHeader - len(reply.Options.ToBytes())
	if request.IsOptionRequested(dhcpv4.OptionDomainNameServer) {
		if dns := addressesForFamily(r.dns, true); len(dns) > 0 {
			available = addDHCP4Option(reply, dhcpv4.OptDNS(dns...), available)
		}
	}
	if request.IsOptionRequested(dhcpv4.OptionNetBIOSOverTCPIPNameServer) {
		if wins := addressesForFamily(r.wins, true); len(wins) > 0 {
			available = addDHCP4Option(reply, dhcpv4.OptNetBIOSNameServers(wins...), available)
		}
	}
	if len(r.searchDomains) > 0 {
		if request.IsOptionRequested(dhcpv4.OptionDomainName) {
			available = addDHCP4Option(reply, dhcpv4.OptDomainName(r.searchDomains[0]), available)
		}
		if request.IsOptionRequested(dhcpv4.OptionDNSDomainSearchList) {
			available = addDHCP4Option(reply, dhcpv4.OptDomainSearch(&rfc1035label.Labels{Labels: r.searchDomains}), available)
		}
	}
	var routeCode dhcpv4.OptionCode
	switch {
	case request.IsOptionRequested(dhcpv4.OptionClasslessStaticRoute):
		routeCode = dhcpv4.OptionClasslessStaticRoute
	case request.IsOptionRequested(microsoftRoutes):
		routeCode = microsoftRoutes
	}
	if routeCode != nil {
		var routes dhcpv4.Routes
		var size int
		for _, prefix := range r.routes {
			if !prefix.Addr().Is4() {
				continue
			}
			size += 1 + (prefix.Bits()+7)/8 + 4
			if optionSize(size) > available {
				break
			}
			routes = append(routes, &dhcpv4.Route{
				Dest:   &net.IPNet{IP: prefix.Addr().AsSlice(), Mask: net.CIDRMask(prefix.Bits(), 32)},
				Router: r.local4.AsSlice(),
			})
		}
		if len(routes) > 0 {
			reply.UpdateOption(dhcpv4.Option{Code: routeCode, Value: routes})
		}
	}
	return udpPacket(r.local4, r.lease.Peer4, dhcp4ServerPort, dhcp4ClientPort, reply.ToBytes()), true
}

func addressesForFamily(addresses []netip.Addr, ipv4 bool) []net.IP {
	var result []net.IP
	for _, address := range addresses {
		if address.Is4() == ipv4 {
			result = append(result, address.AsSlice())
		}
	}
	return result
}

func optionSize(length int) int {
	return length + 2*((length+254)/255)
}

func addDHCP4Option(message *dhcpv4.DHCPv4, option dhcpv4.Option, available int) int {
	value := option.Value.ToBytes()
	size := optionSize(len(value))
	if size > available {
		return available
	}
	message.UpdateOption(dhcpv4.OptGeneric(option.Code, value))
	return available - size
}
