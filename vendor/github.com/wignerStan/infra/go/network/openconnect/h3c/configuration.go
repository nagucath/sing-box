package h3c

import "net/netip"

// Configuration contains the gateway's IPv4 address, routes, and packet limit.
// An empty Routes list does not imply a default route.
type Configuration struct {
	MTU       uint32
	Addresses []netip.Prefix
	Routes    []netip.Prefix
}
