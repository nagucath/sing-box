package ip

import (
	"crypto/rand"
	"net"
	"net/netip"
	"slices"
	"time"

	"github.com/sagernet/sing-tun/gtcpip/header"
	"github.com/sagernet/sing/common"

	"github.com/gofrs/uuid/v5"
	"github.com/insomniacslk/dhcp/dhcpv6"
	"github.com/insomniacslk/dhcp/iana"
	"github.com/insomniacslk/dhcp/rfc1035label"
)

const (
	dhcp6ClientPort = 546
	dhcp6ServerPort = 547
)

var allDHCPServers = netip.MustParseAddr("ff02::1:2")

type dhcp6Client struct {
	id            *dhcpv6.DUIDUUID
	server        dhcpv6.DUID
	iaid          [4]byte
	managed       bool
	unavailable   bool
	request       *dhcpv6.Message
	started       time.Time
	retry         time.Duration
	attempts      int
	next          time.Time
	rebind        time.Time
	addresses     records[netip.Addr]
	dns           []netip.Addr
	searchDomains []string
}

func (c *dhcp6Client) start(local netip.Addr, managed bool, now time.Time) []byte {
	if c.id == nil {
		c.id = &dhcpv6.DUIDUUID{UUID: common.Must1(uuid.NewV4())}
	} else if c.managed || !managed {
		return nil
	}
	c.managed = managed
	if !managed {
		return c.begin(local, dhcpv6.MessageTypeInformationRequest, nil, now)
	}
	address := local.As16()
	c.iaid = [4]byte(address[12:])
	return c.begin(local, dhcpv6.MessageTypeSolicit, nil, now)
}

func (c *dhcp6Client) begin(local netip.Addr, kind dhcpv6.MessageType, addresses records[netip.Addr], now time.Time) []byte {
	request := &dhcpv6.Message{MessageType: kind}
	rand.Read(request.TransactionID[:])
	request.AddOption(dhcpv6.OptClientID(c.id))
	c.started = now
	c.attempts = 0
	c.retry = time.Second
	switch kind {
	case dhcpv6.MessageTypeSolicit:
		dhcpv6.WithRapidCommit(request)
	case dhcpv6.MessageTypeRequest, dhcpv6.MessageTypeRenew:
		request.AddOption(dhcpv6.OptServerID(c.server))
	}
	if kind == dhcpv6.MessageTypeInformationRequest {
		request.AddOption(dhcpv6.OptRequestedOption(dhcpv6.OptionDNSRecursiveNameServer, dhcpv6.OptionDomainSearchList, dhcpv6.OptionInformationRefreshTime))
	} else {
		request.AddOption(dhcpv6.OptRequestedOption(dhcpv6.OptionDNSRecursiveNameServer, dhcpv6.OptionDomainSearchList))
		association := &dhcpv6.OptIANA{IaId: c.iaid}
		for _, address := range addresses {
			association.Options.Add(&dhcpv6.OptIAAddress{IPv6Addr: address.value.AsSlice()})
		}
		request.AddOption(association)
	}
	if kind == dhcpv6.MessageTypeRenew || kind == dhcpv6.MessageTypeRebind {
		c.retry = 10 * time.Second
	}
	c.request = request
	return c.transmit(local, now)
}

func (c *dhcp6Client) transmit(local netip.Addr, now time.Time) []byte {
	c.request.UpdateOption(dhcpv6.OptElapsedTime(min(now.Sub(c.started), 65535*10*time.Millisecond)))
	c.attempts++
	c.next = now.Add(c.retry)
	maxRetry := time.Hour
	switch c.request.MessageType {
	case dhcpv6.MessageTypeRequest:
		maxRetry = 30 * time.Second
	case dhcpv6.MessageTypeRenew, dhcpv6.MessageTypeRebind:
		c.next = earlier(c.next, c.rebind)
		maxRetry = 10 * time.Minute
	}
	c.retry = min(c.retry*2, maxRetry)
	return udpPacket(local, allDHCPServers, dhcp6ClientPort, dhcp6ServerPort, c.request.ToBytes())
}

func (c *dhcp6Client) expire(now time.Time) {
	if len(c.addresses) == 0 {
		return
	}
	c.addresses.expire(now)
	if len(c.addresses) == 0 {
		*c = dhcp6Client{id: c.id, iaid: c.iaid, managed: true, next: now}
	}
}

func (c *dhcp6Client) tick(local netip.Addr, now time.Time) []byte {
	switch {
	case c.request == nil && c.managed && len(c.addresses) == 0:
		return c.begin(local, dhcpv6.MessageTypeSolicit, nil, now)
	case !c.rebind.IsZero() && !c.rebind.After(now):
		c.rebind = time.Time{}
		return c.begin(local, dhcpv6.MessageTypeRebind, c.addresses, now)
	case c.request == nil && c.managed:
		return c.begin(local, dhcpv6.MessageTypeRenew, c.addresses, now)
	case c.request == nil:
		return c.begin(local, dhcpv6.MessageTypeInformationRequest, nil, now)
	case c.request.MessageType == dhcpv6.MessageTypeRequest && c.attempts >= 10:
		return c.begin(local, dhcpv6.MessageTypeSolicit, nil, now)
	default:
		return c.transmit(local, now)
	}
}

func (c *dhcp6Client) handle(local netip.Addr, payload []byte, now time.Time) []byte {
	if c.request == nil {
		return nil
	}
	reply, err := dhcpv6.MessageFromBytes(slices.Clone(payload))
	if err != nil || reply.TransactionID != c.request.TransactionID {
		return nil
	}
	server := reply.Options.ServerID()
	if server == nil || !c.id.Equal(reply.Options.ClientID()) {
		return nil
	}
	if expected := c.request.Options.ServerID(); expected != nil && !expected.Equal(server) {
		return nil
	}
	advertise := reply.MessageType == dhcpv6.MessageTypeAdvertise
	if advertise {
		if c.request.MessageType != dhcpv6.MessageTypeSolicit {
			return nil
		}
	} else if reply.MessageType != dhcpv6.MessageTypeReply {
		return nil
	}
	status := reply.Options.Status()
	var association *dhcpv6.OptIANA
	if c.managed {
		association = common.Find(reply.Options.IANA(), func(ia *dhcpv6.OptIANA) bool { return ia.IaId == c.iaid })
		if association != nil && association.Options.Status() != nil {
			status = association.Options.Status()
		}
	}
	if status != nil && status.StatusCode != iana.StatusSuccess {
		if status.StatusCode == iana.StatusNoAddrsAvail {
			c.unavailable = true
			if !advertise {
				c.updateDNS(reply)
			}
		}
		if status.StatusCode == iana.StatusNoBinding && (c.request.MessageType == dhcpv6.MessageTypeRenew || c.request.MessageType == dhcpv6.MessageTypeRebind) {
			c.server = server
			c.rebind = time.Time{}
			return c.begin(local, dhcpv6.MessageTypeRequest, c.addresses, now)
		}
		return nil
	}
	if c.managed {
		if association == nil || association.T2 != 0 && association.T1 > association.T2 {
			return nil
		}
		offers := c.addresses
		if advertise {
			offers = nil
		}
		var preferred time.Duration
		for _, offer := range association.Options.Addresses() {
			if offer.PreferredLifetime > offer.ValidLifetime {
				continue
			}
			address := netip.AddrFrom16([16]byte(offer.IPv6Addr))
			offers.set(address, now, offer.ValidLifetime, offer.PreferredLifetime)
			if offer.ValidLifetime == 0 {
				continue
			}
			duration := offer.PreferredLifetime
			if duration == 0 {
				duration = offer.ValidLifetime
			}
			if preferred == 0 || duration < preferred {
				preferred = duration
			}
		}
		if advertise {
			if len(offers) > 0 {
				c.server = server
				return c.begin(local, dhcpv6.MessageTypeRequest, offers, now)
			}
			return nil
		}
		c.addresses = offers
		if len(offers) == 0 {
			c.unavailable = true
			c.request = nil
			c.rebind = time.Time{}
			c.updateDNS(reply)
			return nil
		}
		if preferred == 0 {
			return nil
		}
		c.server = server
		t1, t2 := association.T1, association.T2
		if t1 == 0 {
			t1 = preferred / 2
		}
		if t2 == 0 {
			t2 = preferred * 4 / 5
		}
		c.next = now.Add(min(t1, t2))
		c.rebind = now.Add(t2)
	} else {
		c.next = now.Add(max(10*time.Minute, reply.Options.InformationRefreshTime(24*time.Hour)))
	}
	c.request = nil
	c.updateDNS(reply)
	return nil
}

func (c *dhcp6Client) updateDNS(reply *dhcpv6.Message) {
	c.dns = common.Map(reply.Options.DNS(), func(address net.IP) netip.Addr {
		return netip.AddrFrom16([16]byte(address))
	})
	c.searchDomains = nil
	if names := reply.Options.DomainSearchList(); names != nil {
		c.searchDomains = appendDomains(nil, names.Labels...)
	}
}

func (r *router) handleDHCP6(source netip.Addr, payload []byte) []byte {
	request, err := dhcpv6.MessageFromBytes(payload)
	if err != nil {
		return nil
	}
	server := &dhcpv6.DUIDUUID{UUID: uuid.NewV5(uuid.NamespaceURL, "sstp://["+r.lease.Local6.String()+"]")}
	if selected := request.Options.ServerID(); selected != nil && !server.Equal(selected) {
		return nil
	}
	reply := &dhcpv6.Message{MessageType: dhcpv6.MessageTypeReply, TransactionID: request.TransactionID}
	reply.AddOption(dhcpv6.OptServerID(server))
	if client := request.Options.ClientID(); client != nil {
		reply.AddOption(dhcpv6.OptClientID(client))
	}
	switch request.MessageType {
	case dhcpv6.MessageTypeSolicit:
		if request.GetOneOption(dhcpv6.OptionRapidCommit) != nil {
			dhcpv6.WithRapidCommit(reply)
		} else {
			reply.MessageType = dhcpv6.MessageTypeAdvertise
		}
	case dhcpv6.MessageTypeRequest, dhcpv6.MessageTypeRenew, dhcpv6.MessageTypeRebind:
	case dhcpv6.MessageTypeInformationRequest:
		reply.AddOption(dhcpv6.OptInformationRefreshTime(24 * time.Hour))
	case dhcpv6.MessageTypeConfirm, dhcpv6.MessageTypeRelease, dhcpv6.MessageTypeDecline:
		status := iana.StatusSuccess
		if request.MessageType == dhcpv6.MessageTypeConfirm {
			for _, association := range request.Options.IANA() {
				for _, address := range association.Options.Addresses() {
					if netip.AddrFrom16([16]byte(address.IPv6Addr)) != r.lease.Peer6 {
						status = iana.StatusNotOnLink
					}
				}
			}
		}
		reply.AddOption(&dhcpv6.OptStatusCode{StatusCode: status})
		return udpPacket(r.local6, source, dhcp6ServerPort, dhcp6ClientPort, reply.ToBytes())
	default:
		return nil
	}
	for i, requested := range request.Options.IANA() {
		association := &dhcpv6.OptIANA{IaId: requested.IaId}
		if i == 0 {
			association.T1 = preferredLifetime / 2
			association.T2 = preferredLifetime * 4 / 5
			association.Options.Add(&dhcpv6.OptIAAddress{
				IPv6Addr:          r.lease.Peer6.AsSlice(),
				PreferredLifetime: preferredLifetime,
				ValidLifetime:     validLifetime,
			})
		} else {
			association.Options.Add(&dhcpv6.OptStatusCode{StatusCode: iana.StatusNoAddrsAvail})
		}
		reply.AddOption(association)
	}
	for _, requested := range request.Options.IAPD() {
		delegation := &dhcpv6.OptIAPD{IaId: requested.IaId}
		delegation.Options.Add(&dhcpv6.OptStatusCode{StatusCode: iana.StatusNoPrefixAvail})
		reply.AddOption(delegation)
	}
	available := int(r.mtu) - header.IPv6MinimumSize - header.UDPMinimumSize - len(reply.ToBytes())
	if dns := addressesForFamily(r.dns, false); len(dns) > 0 && available >= 4+header.IPv6AddressSize {
		count := min(len(dns), (available-4)/header.IPv6AddressSize)
		reply.AddOption(dhcpv6.OptDNS(dns[:count]...))
		available -= 4 + count*header.IPv6AddressSize
	}
	if len(r.searchDomains) > 0 {
		names := &rfc1035label.Labels{Labels: r.searchDomains}
		if names.Length()+4 <= available {
			reply.AddOption(dhcpv6.OptDomainSearchList(names))
		}
	}
	return udpPacket(r.local6, source, dhcp6ServerPort, dhcp6ClientPort, reply.ToBytes())
}
