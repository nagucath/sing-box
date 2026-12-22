package tailcat

import "net/netip"

var nat64Prefix = netip.MustParsePrefix("64:ff9b::/96")

func mapNAT64(address netip.Addr) netip.Addr {
	if !address.Is4() {
		return address
	}
	mapped := nat64Prefix.Addr().As16()
	address4 := address.As4()
	copy(mapped[12:], address4[:])
	return netip.AddrFrom16(mapped)
}

func unmapNAT64(address netip.Addr) netip.Addr {
	if !nat64Prefix.Contains(address) {
		return address
	}
	mapped := address.As16()
	return netip.AddrFrom4([4]byte(mapped[12:]))
}
