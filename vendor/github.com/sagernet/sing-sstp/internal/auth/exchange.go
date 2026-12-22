package auth

import (
	"bytes"
	"encoding/binary"
	"slices"

	"github.com/sagernet/sing/common"
	E "github.com/sagernet/sing/common/exceptions"
)

var ErrAuthenticationFailed = E.New("PPP authentication failed")

type Result struct {
	Method     string
	Username   string
	HLAK       [32]byte
	SendKey    []byte
	ReceiveKey []byte
	LMKey      []byte
	MSK        []byte
}

type protocol interface {
	process(code, identifier byte, data []byte) ([]byte, *Result, error)
}

type Exchange struct {
	protocol protocol
	request  []byte
	response []byte
}

func (c *Config) Start(option []byte, peerMRU uint16) (*Exchange, []byte, error) {
	var exchange Exchange
	var initial []byte
	switch string(option) {
	case optionPAP:
		exchange.protocol = &pap{config: c}
		if !c.Server {
			data := append([]byte{byte(len(c.Username))}, c.Username...)
			data = append(data, byte(len(c.Password)))
			initial = packet(papRequest, 1, append(data, c.Password...))
		}
	case optionCHAP, optionMSCHAP, optionMSCHAPv2:
		method := &chap{config: c, algorithm: option[2]}
		exchange.protocol = method
		if c.Server {
			initial = method.start(1)
		}
	case optionEAP:
		method := &eap{config: c, peerMRU: peerMRU}
		exchange.protocol = method
		if c.Server {
			method.identifier = 1
			initial = eapPacket(eapRequest, method.identifier, eapIdentity, nil)
		}
	default:
		return nil, nil, E.Extend(ErrAuthenticationFailed, "unsupported authentication protocol")
	}
	return &exchange, initial, nil
}

func (e *Exchange) Process(raw []byte) ([]byte, *Result, error) {
	code, identifier, data, err := parsePacket(raw)
	if err != nil {
		return nil, nil, err
	}
	if bytes.Equal(raw, e.request) {
		return e.response, nil, nil
	}
	response, result, err := e.protocol.process(code, identifier, data)
	if err == nil && result == nil && response != nil {
		e.request = slices.Clone(raw)
		e.response = response
	}
	return response, result, err
}

func (e *Exchange) NetworkStarted() *Result {
	// pppd can start NCP immediately after the MS-CHAPv2 Success-Request,
	// without sending an outer EAP Success.
	if method, ok := e.protocol.(*eap); ok && method.methodType == eapMSCHAPv2 {
		return method.pending
	}
	return nil
}

func (e *Exchange) Close() error {
	return common.Close(e.protocol)
}

func packet(code, identifier byte, data []byte) []byte {
	raw := make([]byte, 4+len(data))
	raw[0] = code
	raw[1] = identifier
	binary.BigEndian.PutUint16(raw[2:], uint16(len(raw)))
	copy(raw[4:], data)
	return raw
}

func parsePacket(raw []byte) (code, identifier byte, data []byte, err error) {
	if len(raw) < 4 {
		return 0, 0, nil, E.New("truncated PPP authentication header")
	}
	length := int(binary.BigEndian.Uint16(raw[2:]))
	if length < 4 || length > len(raw) {
		return 0, 0, nil, E.New("invalid PPP authentication packet length: ", length)
	}
	return raw[0], raw[1], raw[4:length], nil
}
