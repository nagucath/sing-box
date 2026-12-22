package tailssh

import (
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/sagernet/sing-tailscale/control"
	"github.com/sagernet/sing/common"
	E "github.com/sagernet/sing/common/exceptions"
)

type matchRequest struct {
	peer    *control.Node
	profile control.UserProfile
	source  netip.Addr
	sshUser string
}

type decision struct {
	action    *control.SSHAction
	localUser string
	acceptEnv []string
	expires   time.Time
}

func match(policy *control.SSHPolicy, request matchRequest, now time.Time, nonRoot func() bool) (*decision, error) {
	if policy == nil {
		return nil, E.New("no SSH policy")
	}
	var userMismatch bool
	for _, rule := range policy.Rules {
		if rule.Action == nil || expired(rule.RuleExpires, now) || !slices.ContainsFunc(rule.Principals, request.matches) {
			continue
		}
		result := &decision{action: rule.Action, expires: rule.RuleExpires}
		if rule.Action.Reject {
			return result, nil
		}
		localUser, explicit := rule.SSHUsers[request.sshUser]
		if !explicit {
			localUser = rule.SSHUsers["*"]
		}
		if localUser == "=" {
			if !nonRoot() {
				userMismatch = true
				continue
			}
			localUser = request.sshUser
		}
		if localUser == "" {
			userMismatch = true
			continue
		}
		result.localUser = localUser
		result.acceptEnv = rule.AcceptEnv
		return result, nil
	}
	if userMismatch {
		return nil, E.New("tailnet policy does not permit the requested user")
	}
	return nil, E.New("no matching SSH rule")
}

func (r matchRequest) matches(principal control.SSHPrincipal) bool {
	switch {
	case principal.Any:
		return true
	case principal.Node != "" && principal.Node == r.peer.StableID:
		return true
	case principal.UserLogin != "" && principal.UserLogin == r.profile.LoginName:
		return true
	case principal.NodeIP != "":
		address, err := netip.ParseAddr(principal.NodeIP)
		return err == nil && address == r.source
	}
	return false
}

func expired(expires, now time.Time) bool {
	return !expires.IsZero() && !now.Before(expires)
}

func (d *decision) recording(final *control.SSHAction) ([]netip.AddrPort, *control.SSHRecorderFailureAction) {
	if len(final.Recorders) > 0 {
		return final.Recorders, final.OnRecordingFailure
	}
	return d.action.Recorders, d.action.OnRecordingFailure
}

func (d *decision) recheck(final *control.SSHAction, fresh *decision, now time.Time) error {
	action := fresh.action
	switch {
	case action.Reject:
		return E.New("rule changed from accept to reject")
	case action.Accept && action.HoldAndDelegate != "":
		return E.New("malformed action: both accept and hold-and-delegate")
	case !action.Accept && action.HoldAndDelegate == "":
		return E.New("malformed action: neither accept, reject, nor hold-and-delegate")
	case fresh.localUser != d.localUser:
		return E.New("local user changed from ", d.localUser, " to ", fresh.localUser)
	}
	for _, pattern := range d.acceptEnv {
		if !slices.Contains(fresh.acceptEnv, pattern) && (strings.ContainsAny(pattern, "*?") || !fresh.allowsEnv(pattern)) {
			return E.New("accept-env pattern removed")
		}
	}
	effective := action
	if !action.Accept {
		if d.action.Accept && !expired(d.expires, now) {
			return E.New("rule changed from accept to hold-and-delegate")
		}
		effective = final
	}
	oldRecorders, oldFailure := d.recording(final)
	freshRecorders, freshFailure := fresh.recording(effective)
	if recordersChanged(oldRecorders, freshRecorders) {
		return E.New("session recording obligation changed")
	}
	if common.PtrValueOrDefault(oldFailure) != common.PtrValueOrDefault(freshFailure) {
		return E.New("recording-failure policy changed")
	}
	switch {
	case final.AllowLocalPortForwarding && !effective.AllowLocalPortForwarding:
		return E.New("local port forwarding revoked")
	case final.AllowRemotePortForwarding && !effective.AllowRemotePortForwarding:
		return E.New("remote port forwarding revoked")
	case final.AllowAgentForwarding && !effective.AllowAgentForwarding:
		return E.New("agent forwarding revoked")
	case effective.SessionDuration != 0 && (final.SessionDuration == 0 || effective.SessionDuration < final.SessionDuration):
		return E.New("session duration cap shortened from ", final.SessionDuration, " to ", effective.SessionDuration)
	}
	return nil
}

func recordersChanged(old, fresh []netip.AddrPort) bool {
	if len(old) != len(fresh) {
		return true
	}
	counts := make(map[netip.AddrPort]int, len(old))
	for _, recorder := range old {
		counts[recorder]++
	}
	for _, recorder := range fresh {
		if counts[recorder] == 0 {
			return true
		}
		counts[recorder]--
	}
	return false
}
