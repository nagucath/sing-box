package auth

import (
	"crypto/tls"
	"encoding/binary"

	E "github.com/sagernet/sing/common/exceptions"
)

const (
	eapExtensions      = 33
	eapExpanded        = 254
	peapRecordSize     = 16384
	peapRecordOverhead = 5 + 8 + 16 + (6 - 4)
)

type peapSession struct {
	inner         eap
	tunnelKey     []byte
	outerTLVs     []byte
	authenticated *Result
	binding       *peapBinding
}

func (m *tlsMethod) authenticatePEAP(conn *tls.Conn, tunnelKey []byte) (*Result, error) {
	config := *m.config
	config.eapTypes = config.peapTypes
	if config.Username != "" {
		config.Identity = config.Username
	}
	session := peapSession{
		inner:     eap{config: &config, peerMRU: m.peerMRU - peapRecordOverhead},
		tunnelKey: tunnelKey,
		outerTLVs: m.outerTLVs,
	}
	defer session.inner.Close()
	if config.Server {
		_, err := conn.Write([]byte{eapIdentity})
		if err != nil {
			return nil, E.Cause(err, "send PEAP identity request")
		}
	}
	var buffer [peapRecordSize]byte
	for {
		n, err := conn.Read(buffer[:])
		if err != nil {
			return nil, E.Cause(err, "read PEAP message")
		}
		response, result, err := session.process(m.identifier, buffer[:n])
		if response != nil {
			_, writeErr := conn.Write(response)
			if writeErr != nil {
				return nil, E.Errors(err, E.Cause(writeErr, "send PEAP message"))
			}
		}
		if err != nil || result != nil {
			return result, err
		}
	}
}

func (s *peapSession) process(identifier byte, data []byte) ([]byte, *Result, error) {
	server := s.inner.config.Server
	code := byte(eapRequest)
	if server {
		code = eapResponse
	}
	compressed := true
	if len(data) >= 5 && data[0] == code && int(binary.BigEndian.Uint16(data[2:])) == len(data) {
		identifier = data[1]
		data = data[4:]
		compressed = false
	}
	if len(data) == 0 {
		return nil, nil, E.New("empty inner EAP message")
	}
	if data[0] == eapExtensions {
		return s.finish(identifier, data[1:])
	}
	if s.authenticated != nil {
		return nil, nil, E.New("expected PEAP result response")
	}
	if !server && data[0] == eapExpanded {
		if len(data) == 12 && binary.BigEndian.Uint32(data[:4]) == 0xfe000137 && binary.BigEndian.Uint32(data[4:8]) == 0x22 {
			capabilities := binary.BigEndian.AppendUint32(data[1:8], 1)
			return eapPacket(eapResponse, identifier, eapExpanded, capabilities), nil, nil
		}
		return append([]byte{eapNak}, s.inner.config.eapTypes...), nil, nil
	}
	s.inner.identifier = identifier
	response, result, err := s.inner.process(code, identifier, data)
	if err != nil {
		err = E.Cause(err, "PEAP inner authentication")
		if server {
			return s.resultPacket(eapRequest, identifier+1, peapFailure), nil, err
		}
	}
	if result != nil {
		s.authenticated = result
		s.binding = newPEAPBinding(s.tunnelKey, result.HLAK)
		return s.resultPacket(eapRequest, identifier+1, peapSuccess), nil, nil
	}
	if compressed && response != nil {
		response = response[4:]
	}
	return response, nil, err
}

func (s *peapSession) finish(identifier byte, data []byte) ([]byte, *Result, error) {
	server := s.inner.config.Server
	if !server {
		if s.inner.pending == nil {
			return s.resultPacket(eapResponse, identifier, peapFailure), nil, E.Extend(ErrAuthenticationFailed, "PEAP result before inner authentication")
		}
		s.authenticated = s.inner.pending
		s.binding = newPEAPBinding(s.tunnelKey, s.authenticated.HLAK)
	} else if s.authenticated == nil {
		return nil, nil, E.New("unexpected PEAP result")
	}
	bound, err := s.binding.verifyResult(data, s.outerTLVs, server)
	if err != nil {
		if server {
			return nil, nil, err
		}
		return s.resultPacket(eapResponse, identifier, peapFailure), nil, err
	}
	msk := s.tunnelKey
	if bound {
		msk = peapPRF(s.binding.ipmk, []byte("Session Key Generating Function\x00"), 128)[:64]
	} else {
		s.binding = nil
	}
	var response []byte
	if !server {
		response = s.resultPacket(eapResponse, identifier, peapSuccess)
	}
	return response, &Result{Method: "peap", Username: s.authenticated.Username, MSK: msk, HLAK: [32]byte(msk)}, nil
}
