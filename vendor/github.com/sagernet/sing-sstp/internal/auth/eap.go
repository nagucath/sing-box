package auth

import (
	"slices"

	"github.com/sagernet/sing/common"
	E "github.com/sagernet/sing/common/exceptions"
)

const (
	eapRequest  = 1
	eapResponse = 2
	eapSuccess  = 3
	eapFailure  = 4

	eapIdentity     = 1
	eapNotification = 2
	eapNak          = 3
	eapMD5          = 4
	eapTLS          = 13
	eapPEAP         = 25
	eapMSCHAPv2     = 26
)

type eapMethod interface {
	start(identifier byte) ([]byte, error)
	process(identifier byte, data []byte) ([]byte, *Result, error)
}

type eap struct {
	config     *Config
	peerMRU    uint16
	identifier byte
	identity   string
	methodType byte
	method     eapMethod
	tried      []byte
	pending    *Result
}

func eapPacket(code, identifier, method byte, data []byte) []byte {
	raw := make([]byte, 1+len(data))
	raw[0] = method
	copy(raw[1:], data)
	return packet(code, identifier, raw)
}

func (e *eap) Close() error {
	return common.Close(e.method)
}

func (e *eap) selectMethod(method byte) {
	common.Close(e.method)
	e.methodType = method
	switch method {
	case eapMD5:
		e.method = &md5Method{chap: chap{config: e.config, algorithm: chapMD5}, identity: e.identity}
	case eapMSCHAPv2:
		e.method = &msCHAPv2Method{chap: chap{config: e.config, algorithm: chapMSCHAPv2}}
	case eapTLS, eapPEAP:
		e.method = newTLSMethod(e.config, e.peerMRU, method)
	}
}

func (e *eap) process(code, identifier byte, data []byte) ([]byte, *Result, error) {
	if e.config.Server {
		if code != eapResponse || identifier != e.identifier {
			return nil, nil, nil
		}
		if len(data) == 0 {
			return nil, nil, E.New("missing EAP response type")
		}
		response, result, err := e.processResponse(data[0], data[1:])
		if err != nil {
			return packet(eapFailure, identifier, nil), nil, err
		}
		if result != nil {
			e.setMPPEKeys(result)
			return packet(eapSuccess, identifier, nil), result, nil
		}
		e.identifier++
		return eapPacket(eapRequest, e.identifier, e.methodType, response), nil, nil
	}

	switch code {
	case eapSuccess:
		if e.pending == nil {
			return nil, nil, E.Extend(ErrAuthenticationFailed, "unexpected EAP success")
		}
		e.setMPPEKeys(e.pending)
		return nil, e.pending, nil
	case eapFailure:
		return nil, nil, ErrAuthenticationFailed
	case eapRequest:
		if len(data) == 0 {
			return nil, nil, E.New("missing EAP request type")
		}
	default:
		return nil, nil, nil
	}
	method := data[0]
	switch method {
	case eapIdentity:
		return eapPacket(eapResponse, identifier, method, []byte(e.config.Identity)), nil, nil
	case eapNotification:
		return eapPacket(eapResponse, identifier, method, nil), nil, nil
	}
	if e.method == nil {
		if !slices.Contains(e.config.eapTypes, method) {
			return eapPacket(eapResponse, identifier, eapNak, e.config.eapTypes), nil, nil
		}
		e.selectMethod(method)
	} else if method != e.methodType {
		return nil, nil, E.Extend(ErrAuthenticationFailed, "unexpected EAP method: ", method)
	}
	response, result, err := e.method.process(identifier, data[1:])
	if err != nil && response == nil {
		return nil, nil, err
	}
	e.pending = result
	return eapPacket(eapResponse, identifier, method, response), nil, err
}

func (e *eap) processResponse(method byte, data []byte) ([]byte, *Result, error) {
	if e.method == nil {
		if method != eapIdentity {
			return nil, nil, E.New("expected EAP identity")
		}
		e.identity = string(data)
	} else if method != eapNak {
		if method != e.methodType {
			return nil, nil, E.Extend(ErrAuthenticationFailed, "unexpected EAP response type: ", method)
		}
		return e.method.process(e.identifier, data)
	}
	for _, candidate := range e.config.eapTypes {
		if slices.Contains(e.tried, candidate) || method == eapNak && !slices.Contains(data, candidate) {
			continue
		}
		e.tried = append(e.tried, candidate)
		e.selectMethod(candidate)
		request, err := e.method.start(e.identifier + 1)
		return request, nil, err
	}
	return nil, nil, E.Extend(ErrAuthenticationFailed, "no common EAP method")
}

func (e *eap) setMPPEKeys(result *Result) {
	if e.methodType != eapTLS && e.methodType != eapPEAP {
		return
	}
	send, receive := result.MSK[:16], result.MSK[32:48]
	if e.config.Server {
		send, receive = receive, send
	}
	result.SendKey, result.ReceiveKey = send, receive
}
