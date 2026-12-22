//go:build !linux && !darwin && !windows

package gateway

import "net/netip"

func Default() netip.Addr {
	return netip.Addr{}
}
