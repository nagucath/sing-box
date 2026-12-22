//go:build !linux || android

package tailscale

func systemIPv6Available() bool {
	return true
}
