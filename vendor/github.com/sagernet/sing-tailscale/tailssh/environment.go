package tailssh

import (
	"slices"
	"strings"
)

const (
	maxAcceptEnvNameLength = 256
	envCapability          = "ssh-env-vars"
)

func (a *Authorization[U]) AcceptEnv(environ []string) []string {
	var acceptEnv []string
	if len(a.decision.acceptEnv) > 0 {
		network := a.conn.server.client.Snapshot().Network
		if network != nil && (slices.Contains(network.Self.Capabilities, envCapability) || network.Self.HasCap(envCapability)) {
			acceptEnv = a.decision.acceptEnv
		}
	}
	return slices.DeleteFunc(slices.Clone(environ), func(pair string) bool {
		return !acceptEnvPair(pair, acceptEnv)
	})
}

func acceptEnvPair(pair string, patterns []string) bool {
	name, value, found := strings.Cut(pair, "=")
	if !found || len(name) > maxAcceptEnvNameLength || strings.ContainsRune(pair, 0) || isDangerousEnvVar(name) || forbiddenEnvKey(name) {
		return false
	}
	switch {
	case name == "USER", name == "LOGNAME", name == "HOME", name == "SHELL", name == "PATH":
		return false
	case name == "TERM":
		if !strings.Contains(value, "/") {
			return true
		}
	case name == "LANG", strings.HasPrefix(name, "LC_"):
		if !strings.Contains(value, "/") && !strings.HasPrefix(value, "-") {
			return true
		}
	}
	return slices.ContainsFunc(patterns, func(pattern string) bool {
		return matchAcceptEnvPattern(pattern, name)
	})
}

func isDangerousEnvVar(name string) bool {
	upper := strings.ToUpper(name)
	if strings.HasPrefix(upper, "LD_") || strings.HasPrefix(upper, "DYLD_") {
		return true
	}
	switch upper {
	case "GOTRACEBACK", "GCONV_PATH", "LOCPATH", "NLSPATH", "HOSTALIASES", "RES_OPTIONS", "GLIBC_TUNABLES",
		"IFS", "ENV", "BASH_ENV", "SHELLOPTS", "BASHOPTS", "PS4", "GLOBIGNORE":
		return true
	}
	return false
}

func forbiddenEnvKey(name string) bool {
	if name == "" {
		return true
	}
	for _, r := range name {
		if r != '_' && r != '-' && (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && (r < '0' || r > '9') {
			return true
		}
	}
	return false
}

func (d *decision) allowsEnv(name string) bool {
	return slices.ContainsFunc(d.acceptEnv, func(pattern string) bool {
		return matchAcceptEnvPattern(pattern, name)
	})
}

func matchAcceptEnvPattern(pattern string, target string) bool {
	var (
		patternIndex, targetIndex int
		starPattern               = -1
		starTarget                = -1
	)
	for targetIndex < len(target) {
		switch {
		case patternIndex < len(pattern) && pattern[patternIndex] == '*':
			starPattern = patternIndex
			starTarget = targetIndex
			patternIndex++
		case patternIndex < len(pattern) && (pattern[patternIndex] == '?' || pattern[patternIndex] == target[targetIndex]):
			patternIndex++
			targetIndex++
		case starPattern >= 0:
			patternIndex = starPattern + 1
			starTarget++
			targetIndex = starTarget
		default:
			return false
		}
	}
	for patternIndex < len(pattern) && pattern[patternIndex] == '*' {
		patternIndex++
	}
	return patternIndex == len(pattern)
}
