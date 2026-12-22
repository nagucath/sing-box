package noise

import (
	"crypto/mlkem"
	"crypto/rand"
	"encoding/binary"

	E "github.com/sagernet/sing/common/exceptions"

	"golang.org/x/crypto/chacha20poly1305"
)

const (
	responseHeader     = 12 + 32
	ResponseSize       = responseHeader + chacha20poly1305.Overhead + macSize
	HybridResponseSize = ResponseSize + mlkem.CiphertextSize768 + chacha20poly1305.Overhead
)

func responseFields(packet []byte) (kem, tag []byte) {
	end := len(packet) - macSize
	start := end - chacha20poly1305.Overhead
	return packet[responseHeader:start], packet[start:end]
}

func (t *transcript) responseDH(ephemeral, private, remote [32]byte, hybrid bool) ([32]byte, error) {
	t.mixHash(ephemeral[:])
	t.mixKey(ephemeral[:])
	var key [32]byte
	var err error
	if hybrid {
		err = t.mixDH(private, remote, &key)
	} else {
		err = t.mixDH(private, remote)
	}
	return key, err
}

func (r *Request) Respond(sender uint32, psk [32]byte) ([]byte, Keys, error) {
	state := r.state
	var private [32]byte
	rand.Read(private[:])
	ephemeral := publicKey(private)
	key, err := state.responseDH(ephemeral, private, r.ephemeral, r.Hybrid)
	if err != nil {
		return nil, Keys{}, err
	}
	size := ResponseSize
	if r.Hybrid {
		size = HybridResponseSize
	}
	packet := make([]byte, size)
	binary.LittleEndian.PutUint32(packet, TypeResponse)
	binary.LittleEndian.PutUint32(packet[4:], sender)
	binary.LittleEndian.PutUint32(packet[8:], r.Sender)
	copy(packet[12:], ephemeral[:])
	kem, tag := responseFields(packet)
	if r.Hybrid {
		shared, ciphertext := r.kem.Encapsulate()
		state.seal(key, 0, kem, ciphertext)
		state.mixKey(shared)
		clear(shared)
	}
	err = state.mixDH(private, r.Remote)
	if err != nil {
		return nil, Keys{}, err
	}
	state.seal(state.mixPSK(psk), 0, tag, nil)
	return packet, state.split(r.Sender, false), nil
}

func (i *Initiator) Finish(packet []byte, psk [32]byte) (Keys, error) {
	hybrid := i.kem != nil
	size := ResponseSize
	if hybrid {
		size = HybridResponseSize
	}
	if len(packet) != size || binary.LittleEndian.Uint32(packet)&^RetryMask != TypeResponse || binary.LittleEndian.Uint32(packet[8:]) != i.index {
		return Keys{}, E.New("invalid WireGuard response")
	}
	state := i.state
	ephemeral := [32]byte(packet[12:])
	key, err := state.responseDH(ephemeral, i.ephemeral, ephemeral, hybrid)
	if err != nil {
		return Keys{}, err
	}
	kem, tag := responseFields(packet)
	if hybrid {
		var ciphertext [mlkem.CiphertextSize768]byte
		err = state.open(key, 0, ciphertext[:], kem)
		if err != nil {
			return Keys{}, err
		}
		shared, err := i.kem.Decapsulate(ciphertext[:])
		if err != nil {
			return Keys{}, err
		}
		state.mixKey(shared)
		clear(shared)
	}
	err = state.mixDH(i.private, ephemeral)
	if err != nil {
		return Keys{}, err
	}
	err = state.open(state.mixPSK(psk), 0, nil, tag)
	if err != nil {
		return Keys{}, err
	}
	return state.split(binary.LittleEndian.Uint32(packet[4:]), true), nil
}
