package auth

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"encoding/binary"

	E "github.com/sagernet/sing/common/exceptions"
)

const (
	peapResultTLV  = 3
	peapBindingTLV = 12
	peapSuccess    = 1
	peapFailure    = 2
)

type peapBinding struct {
	ipmk []byte
	cmk  []byte
}

func newPEAPBinding(tunnelKey []byte, innerKey [32]byte) *peapBinding {
	seed := append([]byte("Inner Methods Compound Keys"), innerKey[:]...)
	keys := peapPRF(tunnelKey[:40], seed, 60)
	return &peapBinding{ipmk: keys[:40], cmk: keys[40:]}
}

func peapPRF(key, seed []byte, length int) []byte {
	mac := hmac.New(sha1.New, key)
	var previous []byte
	keyMaterial := make([]byte, 0, length+sha1.Size-1)
	for i := byte(1); len(keyMaterial) < length; i++ {
		mac.Reset()
		mac.Write(previous)
		mac.Write(seed)
		mac.Write([]byte{i, 0, 0})
		keyMaterial = mac.Sum(keyMaterial)
		previous = keyMaterial[len(keyMaterial)-sha1.Size:]
	}
	return keyMaterial[:length]
}

func (b *peapBinding) compoundMAC(tlv, outerTLVs []byte) []byte {
	mac := hmac.New(sha1.New, b.cmk)
	mac.Write(tlv[:40])
	var zero [sha1.Size]byte
	mac.Write(zero[:])
	mac.Write([]byte{eapPEAP})
	mac.Write(outerTLVs)
	return mac.Sum(nil)
}

func (s *peapSession) resultPacket(code, identifier, status byte) []byte {
	data := []byte{0x80, peapResultTLV, 0, 2, 0, status}
	if status == peapSuccess && s.binding != nil {
		var binding [60]byte
		binding[1] = peapBindingTLV
		binding[3] = 56
		if code == eapResponse {
			binding[7] = 1
		}
		rand.Read(binding[8:40])
		copy(binding[40:], s.binding.compoundMAC(binding[:], s.outerTLVs))
		data = append(data, binding[:]...)
	}
	return eapPacket(code, identifier, eapExtensions, data)
}

func (b *peapBinding) verifyResult(data, outerTLVs []byte, server bool) (bool, error) {
	var success, bound bool
	for len(data) > 0 {
		if len(data) < 4 {
			return false, E.New("truncated PEAP TLV")
		}
		kind := binary.BigEndian.Uint16(data)
		length := int(binary.BigEndian.Uint16(data[2:]))
		if length > len(data)-4 {
			return false, E.New("truncated PEAP TLV value")
		}
		tlv := data[:4+length]
		data = data[len(tlv):]
		switch kind & 0x3fff {
		case peapResultTLV:
			if length != 2 || binary.BigEndian.Uint16(tlv[4:]) != peapSuccess {
				return false, ErrAuthenticationFailed
			}
			success = true
		case peapBindingTLV:
			var subtype byte
			if server {
				subtype = 1
			}
			if length != 56 || tlv[7] != subtype || !hmac.Equal(tlv[40:], b.compoundMAC(tlv, outerTLVs)) {
				return false, E.Extend(ErrAuthenticationFailed, "invalid PEAP crypto binding")
			}
			bound = true
		default:
			if kind&0x8000 != 0 {
				return false, E.New("unsupported mandatory PEAP TLV: ", kind&0x3fff)
			}
		}
	}
	if !success {
		return false, E.New("missing PEAP result")
	}
	return bound, nil
}
