package auth

import (
	"slices"

	E "github.com/sagernet/sing/common/exceptions"
)

const (
	papRequest = 1
	papAck     = 2
	papNak     = 3
)

type pap struct {
	config *Config
}

func (p *pap) process(code, identifier byte, data []byte) ([]byte, *Result, error) {
	if !p.config.Server {
		if identifier != 1 {
			return nil, nil, nil
		}
		switch code {
		case papAck:
			return nil, &Result{Method: "pap", Username: p.config.Username}, nil
		case papNak:
			if len(data) > 1 {
				return nil, nil, E.Extend(ErrAuthenticationFailed, string(data[1:]))
			}
			return nil, nil, ErrAuthenticationFailed
		default:
			return nil, nil, nil
		}
	}
	if code != papRequest {
		return nil, nil, nil
	}
	if len(data) < 2 || len(data) < 2+int(data[0]) {
		return nil, nil, E.New("truncated PAP username")
	}
	nameLength := int(data[0])
	username, passwords := p.config.credentials(string(data[1 : 1+nameLength]))
	data = data[1+nameLength:]
	if len(data) < 1+int(data[0]) {
		return nil, nil, E.New("truncated PAP password")
	}
	if !slices.Contains(passwords, string(data[1:1+int(data[0])])) {
		return packet(papNak, identifier, []byte{0}), nil, ErrAuthenticationFailed
	}
	return packet(papAck, identifier, []byte{0}), &Result{Method: "pap", Username: username}, nil
}
