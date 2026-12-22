package wire

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha1"
	"crypto/sha256"
	"hash"

	"github.com/sagernet/sing/common/buf"
	E "github.com/sagernet/sing/common/exceptions"
)

const (
	hashSHA1   = 1
	hashSHA256 = 2
)

func bindingValue(packet *buf.Buffer, id byte, size int) ([]byte, error) {
	attributes, err := parseAttributes(packet)
	if err != nil {
		return nil, err
	}
	var binding []byte
	for _, attr := range attributes {
		switch attr.id {
		case id:
			if binding != nil || len(attr.value) != size {
				return nil, E.Cause(ErrInvalidControl, "invalid SSTP crypto binding attribute")
			}
			binding = attr.value
		case AttributeStatusInfo:
			err = parseStatus(attr.value)
			if err != nil {
				return nil, err
			}
		}
	}
	if binding == nil {
		return nil, E.Cause(ErrInvalidControl, "missing SSTP crypto binding attribute")
	}
	return binding, nil
}

func (c *Conn) CheckAck(packet *buf.Buffer) error {
	request, err := bindingValue(packet, attributeCryptoBindingRequest, 36)
	if err != nil {
		return err
	}
	switch {
	case request[3]&hashSHA256 != 0:
		c.hashProtocol = hashSHA256
	case request[3]&hashSHA1 != 0:
		c.hashProtocol = hashSHA1
	default:
		return E.New("unsupported SSTP hash protocols: ", request[3])
	}
	copy(c.nonce[:], request[4:])
	return nil
}

func (c *Conn) SendConnected(certificate, hlak []byte) error {
	binding := make([]byte, 100)
	binding[3] = c.hashProtocol
	copy(binding[4:], c.nonce[:])
	newHash := sha256.New
	if c.hashProtocol == hashSHA1 {
		newHash = sha1.New
	}
	certificateHash := newHash()
	certificateHash.Write(certificate)
	copy(binding[36:], certificateHash.Sum(nil))
	frame := controlPacket(CallConnected, attribute{AttributeCryptoBinding, binding})
	copy(frame[len(frame)-32:], compoundMAC(newHash, hlak, frame))
	return c.writeFrame(frame)
}

func (c *Conn) VerifyConnected(packet *buf.Buffer, certificate, hlak []byte) error {
	binding, err := bindingValue(packet, AttributeCryptoBinding, 100)
	if err != nil {
		return err
	}
	var newHash func() hash.Hash
	switch binding[3] {
	case hashSHA256:
		newHash = sha256.New
	case hashSHA1:
		newHash = sha1.New
	default:
		return E.New("unsupported SSTP hash protocol: ", binding[3])
	}
	if !bytes.Equal(binding[4:36], c.nonce[:]) {
		return E.New("SSTP crypto binding nonce mismatch")
	}
	certificateHash := newHash()
	certificateHash.Write(certificate)
	if !bytes.Equal(binding[36:36+certificateHash.Size()], certificateHash.Sum(nil)) {
		return E.New("SSTP certificate hash mismatch")
	}
	received := [32]byte(binding[68:])
	clear(binding[68:])
	expected := compoundMAC(newHash, hlak, packet.Bytes())
	copy(binding[68:], received[:])
	if !hmac.Equal(received[:len(expected)], expected) {
		return E.New("SSTP compound MAC mismatch")
	}
	return nil
}

func compoundMAC(newHash func() hash.Hash, hlak, frame []byte) []byte {
	var key [32]byte
	copy(key[:], hlak)
	derive := hmac.New(newHash, key[:])
	derive.Write([]byte("SSTP inner method derived CMK"))
	derive.Write([]byte{byte(derive.Size()), 0, 1})
	mac := hmac.New(newHash, derive.Sum(nil))
	mac.Write(frame)
	return mac.Sum(nil)
}
