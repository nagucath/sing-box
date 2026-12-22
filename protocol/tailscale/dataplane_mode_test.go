//go:build with_tailscale

package tailscale

import (
	"testing"

	"github.com/sagernet/sing-box/adapter"
	tun "github.com/sagernet/sing-tun"
)

func TestSystemInterfaceEndpointDoesNotImplementPort(t *testing.T) {
	var endpoint adapter.Endpoint = &Endpoint{systemInterface: true}
	if _, loaded := endpoint.(tun.Port); loaded {
		t.Fatal("system-interface endpoint unexpectedly implements tun.Port")
	}
}

func TestUserspaceEndpointImplementsPort(t *testing.T) {
	var endpoint adapter.Endpoint = &userspaceEndpoint{Endpoint: &Endpoint{}}
	if _, loaded := endpoint.(tun.Port); !loaded {
		t.Fatal("userspace endpoint does not implement tun.Port")
	}
}

func TestEndpointCoreOf(t *testing.T) {
	base := &Endpoint{}
	for _, endpoint := range []adapter.Endpoint{base, &userspaceEndpoint{Endpoint: base}} {
		unwrapped, loaded := endpointCoreOf(endpoint)
		if !loaded || unwrapped != base {
			t.Fatalf("endpointCoreOf(%T) = (%p, %v)", endpoint, unwrapped, loaded)
		}
	}
}
