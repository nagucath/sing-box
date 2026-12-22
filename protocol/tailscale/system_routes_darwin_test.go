//go:build with_tailscale && darwin

package tailscale

import (
	"net/netip"
	"slices"
	"testing"

	"github.com/sagernet/sing-tun"
)

// Interface routes carry the tailnet peers. The separate scoped defaults
// serve only applications that explicitly bind a socket to the system TUN.
func TestSystemInterfaceExitRoutes(t *testing.T) {
	peers := []netip.Prefix{netip.MustParsePrefix("100.64.0.2/32"), netip.MustParsePrefix("fd7a:115c:a1e0::2/128")}
	options := tun.Options{
		InterfaceRoute:    true,
		InterfaceScope:    true,
		Inet4Address:      []netip.Prefix{netip.MustParsePrefix("100.64.0.1/32")},
		Inet6Address:      []netip.Prefix{netip.MustParsePrefix("fd7a:115c:a1e0::1/128")},
		Inet4RouteAddress: peers[:1],
		Inet6RouteAddress: peers[1:],
	}
	scoped, err := options.BuildAutoRouteRanges(false)
	defaults := []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0")}
	if err != nil || !slices.Equal(scoped, defaults) {
		t.Fatalf("scoped routes: %v, err: %v", scoped, err)
	}
	unscoped, err := options.BuildInterfaceRouteRanges()
	if err != nil || !slices.Equal(unscoped, peers) {
		t.Fatalf("peer routes: %v, err: %v", unscoped, err)
	}
}
