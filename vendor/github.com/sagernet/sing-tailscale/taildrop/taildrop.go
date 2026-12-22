package taildrop

import (
	"io"
	"net/netip"
	"path/filepath"
	"strings"
	"unicode/utf8"

	"github.com/sagernet/sing-tailscale"
	"github.com/sagernet/sing-tailscale/control"
	E "github.com/sagernet/sing/common/exceptions"
)

const (
	putPath       = "/v0/put/"
	partialSuffix = ".partial"
	deletedSuffix = ".deleted"

	fileSharing       = "https://tailscale.com/cap/file-sharing"
	fileSharingSend   = "https://tailscale.com/cap/file-send"
	fileSharingTarget = "https://tailscale.com/cap/file-sharing-target"

	blockSize = 64 << 10
)

var (
	ErrCanceled = E.New("taildrop: canceled by receiver")

	errFileExists      = E.New("taildrop: file already exists")
	errInvalidFileName = E.New("taildrop: invalid filename")
	errDisabled        = E.New("taildrop: file sharing not enabled by Tailscale admin")
	errDenied          = E.New("taildrop: peer is not a permitted file target")
)

type File struct {
	Name    string
	Size    int64
	Content io.Reader
}

type blockChecksum struct {
	Checksum  string `json:"checksum"`
	Algorithm string `json:"algo"`
	Size      int    `json:"size"`
}

func Enabled(snapshot *tailscale.Snapshot) bool {
	return availability(snapshot) == nil
}

func availability(snapshot *tailscale.Snapshot) error {
	if !snapshot.Online {
		return tailscale.ErrNotReady
	}
	if !snapshot.Network.Self.HasCap(fileSharing) {
		return errDisabled
	}
	return nil
}

func CanSendTo(snapshot *tailscale.Snapshot, peer *control.Node) bool {
	return Enabled(snapshot) && peerTarget(snapshot, peer).IsValid()
}

func peerTarget(snapshot *tailscale.Snapshot, peer *control.Node) netip.AddrPort {
	if peer.Hostinfo.OS == "tvOS" || peer.UnsignedPeerAPIOnly {
		return netip.AddrPort{}
	}
	self := snapshot.Network.Self
	target := peer.PeerAPI(self)
	if !target.IsValid() {
		return netip.AddrPort{}
	}
	if self.User != 0 && self.User == peer.User {
		return target
	}
	if _, allowed := snapshot.PeerCapabilities(target.Addr())[fileSharingTarget]; allowed {
		return target
	}
	return netip.AddrPort{}
}

func canReceive(caller *tailscale.PeerAPICaller) bool {
	snapshot := caller.Snapshot
	peer := caller.Node
	if !Enabled(snapshot) || peer.UnsignedPeerAPIOnly || validateFileName(peer.StableID) != nil {
		return false
	}
	if snapshot.IsSelfUntagged(peer) {
		return true
	}
	_, allowed := snapshot.PeerCapabilities(caller.Source.Addr())[fileSharingSend]
	return allowed
}

func partialName(name string, senderID string) string {
	return name + "." + senderID + partialSuffix
}

func validateFileName(name string) error {
	if !utf8.ValidString(name) ||
		name == "." ||
		len(name) > 255 ||
		strings.ContainsRune(name, 0) ||
		filepath.Base(name) != name ||
		!filepath.IsLocal(name) ||
		strings.HasSuffix(name, partialSuffix) ||
		strings.HasSuffix(name, deletedSuffix) {
		return errInvalidFileName
	}
	return nil
}

func computedName(self *control.Node, peer *control.Node) string {
	selfName := strings.Trim(self.Name, ".")
	suffix := selfName
	if _, rest, hasSuffix := strings.Cut(selfName, "."); hasSuffix {
		suffix = rest
	}
	name := strings.TrimSuffix(peer.Name, ".")
	if suffix != "" {
		if base, trimmed := strings.CutSuffix(name, suffix); trimmed && strings.HasSuffix(base, ".") {
			name = strings.TrimSuffix(base, ".")
		}
	}
	if name != "" {
		return name
	}
	if hostname := sanitizeHostname(peer.Hostinfo.Hostname); hostname != "" {
		return hostname
	}
	return peer.Key.String()
}

func sanitizeHostname(hostname string) string {
	hostname = strings.TrimSuffix(hostname, ".local")
	hostname = strings.TrimSuffix(hostname, ".localdomain")
	hostname = strings.TrimSuffix(hostname, ".lan")
	start, end := 0, min(len(hostname), 63)
	for start < end && !isAlphanumeric(hostname[start]) {
		start++
	}
	for start < end && !isAlphanumeric(hostname[end-1]) {
		end--
	}
	var builder strings.Builder
	for i := start; i < end; i++ {
		c := hostname[i]
		switch {
		case i != start && i != end-1 && (c == ' ' || c == '.' || c == '@' || c == '_'):
			builder.WriteByte('-')
		case isAlphanumeric(c) || c == '-':
			if 'A' <= c && c <= 'Z' {
				c += 'a' - 'A'
			}
			builder.WriteByte(c)
		}
	}
	return builder.String()
}

func isAlphanumeric(c byte) bool {
	return 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9'
}
