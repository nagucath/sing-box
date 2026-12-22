package control

import (
	"net/netip"
	"slices"
)

const (
	PeerAPI4   = "peerapi4"
	PeerAPI6   = "peerapi6"
	PeerAPIDNS = "peerapi-dns-proxy"
)

func PeerAPIServices(addresses []netip.Prefix, port uint16, dnsProxy bool) []Service {
	services := make([]Service, 0, 3)
	if slices.ContainsFunc(addresses, func(prefix netip.Prefix) bool { return prefix.Addr().Is4() }) {
		services = append(services, Service{Proto: PeerAPI4, Port: port})
	}
	if slices.ContainsFunc(addresses, func(prefix netip.Prefix) bool { return prefix.Addr().Is6() }) {
		services = append(services, Service{Proto: PeerAPI6, Port: port})
	}
	if dnsProxy {
		services = append(services, Service{Proto: PeerAPIDNS, Port: 1})
	}
	return services
}

func (n *Node) PeerAPI(self *Node) netip.AddrPort {
	for _, address := range n.Addresses {
		ip := address.Addr()
		if !slices.ContainsFunc(self.Addresses, func(local netip.Prefix) bool {
			return local.Addr().BitLen() == ip.BitLen()
		}) {
			continue
		}
		protocol := PeerAPI4
		if ip.Is6() {
			protocol = PeerAPI6
		}
		for _, service := range n.Hostinfo.Services {
			if service.Proto == protocol && service.Port != 0 {
				return netip.AddrPortFrom(ip, service.Port)
			}
		}
	}
	return netip.AddrPort{}
}

func (n *Node) IsTagged() bool {
	return len(n.Tags) != 0
}

func (n *Node) SupportsDNSProxy() bool {
	return n.Cap >= 54 || slices.ContainsFunc(n.Hostinfo.Services, func(service Service) bool {
		return service.Proto == PeerAPIDNS && service.Port == 1
	})
}
