package auth

import (
	"errors"

	E "github.com/sagernet/sing/common/exceptions"
)

type md5Method struct {
	chap
	identity string
}

func (m *md5Method) start(identifier byte) ([]byte, error) {
	return m.chap.start(identifier)[4:], nil
}

func (m *md5Method) process(identifier byte, data []byte) ([]byte, *Result, error) {
	if m.config.Server {
		if len(data) > 0 && len(data) == 1+int(data[0]) {
			data = append(data, m.identity...)
		}
		result, err := m.verify(data)
		if err != nil {
			return nil, nil, err
		}
		result.Method = "eap-md5"
		return nil, result, nil
	}
	response, err := m.respond(identifier, data)
	if err != nil {
		return nil, nil, err
	}
	m.proof.result.Method = "eap-md5"
	return response, &m.proof.result, nil
}

type msCHAPv2Method struct {
	chap
	outcome byte
}

func (m *msCHAPv2Method) start(identifier byte) ([]byte, error) {
	return m.chap.start(identifier), nil
}

func (m *msCHAPv2Method) process(identifier byte, data []byte) ([]byte, *Result, error) {
	if m.config.Server && m.outcome != 0 {
		if m.outcome != chapSuccess || len(data) == 0 || data[0] != chapSuccess {
			return nil, nil, ErrAuthenticationFailed
		}
		return nil, &m.proof.result, nil
	}
	code, innerID, payload, err := parsePacket(data)
	if err != nil {
		return nil, nil, E.Cause(err, "parse EAP-MSCHAPv2")
	}
	if m.config.Server {
		if code != chapResponse || innerID != m.identifier {
			return nil, nil, E.New("unexpected EAP-MSCHAPv2 response")
		}
	} else if code == chapSuccess || code == chapFailure {
		// pppd increments both IDs for the Success-Request.
		innerID = m.identifier
	} else if code != chapChallenge {
		return nil, nil, E.New("unexpected EAP-MSCHAPv2 request")
	}
	response, result, err := m.chap.process(code, innerID, payload)
	if err != nil {
		if !errors.Is(err, ErrAuthenticationFailed) {
			return nil, nil, err
		}
		if m.config.Server {
			m.outcome = chapFailure
			return response, nil, nil
		}
		return []byte{chapFailure}, nil, err
	}
	if result == nil {
		if response == nil {
			return nil, nil, E.New("incomplete EAP-MSCHAPv2 exchange")
		}
		return response, nil, nil
	}
	result.Method = "eap-mschapv2"
	result.MSK = make([]byte, 64)
	copy(result.MSK, result.HLAK[:])
	if m.config.Server {
		m.outcome = chapSuccess
		return response, nil, nil
	}
	return []byte{chapSuccess}, result, nil
}
