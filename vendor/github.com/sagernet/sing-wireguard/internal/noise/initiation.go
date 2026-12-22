package noise

import (
	"crypto/mlkem"
	"crypto/rand"
	"encoding/binary"
	"time"

	E "github.com/sagernet/sing/common/exceptions"

	"golang.org/x/crypto/chacha20poly1305"
)

const (
	TypeInitiation = 1
	TypeResponse   = 2
	RetryMask      = 1 << 31

	macSize              = 32
	initiationHeader     = 8 + 32
	encryptedIdentity    = 32 + chacha20poly1305.Overhead
	encryptedTimestamp   = 12 + chacha20poly1305.Overhead
	InitiationSize       = initiationHeader + encryptedIdentity + encryptedTimestamp + macSize
	HybridInitiationSize = InitiationSize + mlkem.EncapsulationKeySize768 + chacha20poly1305.Overhead
)

type Initiator struct {
	state     transcript
	index     uint32
	private   [32]byte
	ephemeral [32]byte
	kem       *mlkem.DecapsulationKey768
}

type Request struct {
	Remote    [32]byte
	Timestamp [12]byte
	Sender    uint32
	Hybrid    bool

	state     transcript
	ephemeral [32]byte
	kem       *mlkem.EncapsulationKey768
}

func Timestamp(now time.Time) [12]byte {
	var timestamp [12]byte
	binary.BigEndian.PutUint64(timestamp[:], 0x400000000000000a+uint64(now.Unix()))
	binary.BigEndian.PutUint32(timestamp[8:], uint32(now.Nanosecond())&0xff000000)
	return timestamp
}

func initiationFields(packet []byte) (kem, identity, timestamp []byte) {
	end := len(packet) - macSize
	start := end - encryptedTimestamp - encryptedIdentity
	return packet[initiationHeader:start], packet[start : end-encryptedTimestamp], packet[end-encryptedTimestamp : end]
}

func (local *Identity) Initiate(remote, shared [32]byte, sender uint32, timestamp [12]byte, hybrid bool) (*Initiator, []byte, error) {
	i := &Initiator{index: sender, private: local.private}
	rand.Read(i.ephemeral[:])
	ephemeral := publicKey(i.ephemeral)
	i.state = begin(remote, ephemeral, hybrid)
	var key [32]byte
	err := i.state.mixDH(i.ephemeral, remote, &key)
	if err != nil {
		return nil, nil, err
	}
	size := InitiationSize
	if hybrid {
		size = HybridInitiationSize
	}
	packet := make([]byte, size)
	binary.LittleEndian.PutUint32(packet, TypeInitiation)
	binary.LittleEndian.PutUint32(packet[4:], sender)
	copy(packet[8:], ephemeral[:])
	kem, identity, stamp := initiationFields(packet)
	var nonce byte
	if hybrid {
		i.kem, err = mlkem.GenerateKey768()
		if err != nil {
			return nil, nil, err
		}
		i.state.seal(key, 0, kem, i.kem.EncapsulationKey().Bytes())
		nonce = 1
	}
	i.state.seal(key, nonce, identity, local.Public[:])
	i.state.mixKey(shared[:], &key)
	i.state.seal(key, 0, stamp, timestamp[:])
	return i, packet, nil
}

func (local *Identity) Accept(packet []byte, lookup func([32]byte) ([32]byte, bool)) (*Request, error) {
	hybrid := len(packet) == HybridInitiationSize
	if (!hybrid && len(packet) != InitiationSize) || binary.LittleEndian.Uint32(packet)&^RetryMask != TypeInitiation {
		return nil, E.New("invalid WireGuard initiation")
	}
	r := &Request{
		Sender:    binary.LittleEndian.Uint32(packet[4:]),
		Hybrid:    hybrid,
		ephemeral: [32]byte(packet[8:]),
	}
	r.state = begin(local.Public, r.ephemeral, hybrid)
	var key [32]byte
	err := r.state.mixDH(local.private, r.ephemeral, &key)
	if err != nil {
		return nil, err
	}
	kem, identity, stamp := initiationFields(packet)
	var nonce byte
	var encapsulationKey []byte
	if hybrid {
		encapsulationKey = make([]byte, mlkem.EncapsulationKeySize768)
		err = r.state.open(key, 0, encapsulationKey, kem)
		if err != nil {
			return nil, err
		}
		nonce = 1
	}
	err = r.state.open(key, nonce, r.Remote[:], identity)
	if err != nil {
		return nil, err
	}
	shared, known := lookup(r.Remote)
	if !known {
		return nil, E.New("unknown WireGuard peer")
	}
	r.state.mixKey(shared[:], &key)
	err = r.state.open(key, 0, r.Timestamp[:], stamp)
	if err != nil {
		return nil, err
	}
	if hybrid {
		r.kem, err = mlkem.NewEncapsulationKey768(encapsulationKey)
		if err != nil {
			return nil, err
		}
	}
	return r, nil
}
