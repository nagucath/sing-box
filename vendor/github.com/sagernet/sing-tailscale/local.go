package tailscale

import (
	"net/netip"

	N "github.com/sagernet/sing/common/network"
)

type LocalService uint8

const (
	LocalServiceNone LocalService = iota
	LocalServiceReject
	LocalServiceDNS
	LocalServiceSSH
	LocalServicePeerAPI
)

func (c *Client) LocalService(network string, source, destination netip.AddrPort) LocalService {
	snapshot := c.Snapshot()
	address := destination.Addr().Unmap()
	if c.options.SystemInterface && (address == MagicDNS4 || address == MagicDNS6) {
		if destination.Port() == 53 && (network == N.NetworkTCP || network == N.NetworkUDP) && snapshot.IsLocalAddress(source.Addr().Unmap()) {
			return LocalServiceDNS
		}
		return LocalServiceReject
	}
	if network != N.NetworkTCP || !snapshot.Online || !snapshot.IsLocalAddress(address) {
		return LocalServiceNone
	}
	switch destination.Port() {
	case 22:
		if len(c.runtime.SSHHostKeys) != 0 {
			return LocalServiceSSH
		}
	case c.peerAPIPort:
		return LocalServicePeerAPI
	}
	return LocalServiceNone
}

func (c *Client) InboundDestination(destination netip.Addr) netip.Addr {
	destination = destination.Unmap()
	if c.Snapshot().IsLocalAddress(destination) {
		if destination.Is4() {
			return netip.AddrFrom4([4]byte{127, 0, 0, 1})
		}
		return netip.IPv6Loopback()
	}
	return UnmapVia(destination)
}
