//go:build !tvos

package tailscale

import "runtime"

var hostOS = func() string {
	switch runtime.GOOS {
	case "darwin":
		return "macOS"
	case "ios":
		return "iOS"
	default:
		return runtime.GOOS
	}
}()
