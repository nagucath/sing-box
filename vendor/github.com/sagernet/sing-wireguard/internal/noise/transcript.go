package noise

import (
	"crypto/cipher"
	"hash"
	"io"

	"golang.org/x/crypto/blake2s"
	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/curve25519"
	"golang.org/x/crypto/hkdf"
)

type Keys struct {
	Send        cipher.AEAD
	Receive     cipher.AEAD
	RemoteIndex uint32
}

type Identity struct {
	private [32]byte
	Public  [32]byte
}

func NewIdentity(private [32]byte) Identity {
	return Identity{private: private, Public: publicKey(private)}
}

func (local *Identity) SharedSecret(remote [32]byte) ([32]byte, error) {
	shared, err := curve25519.X25519(local.private[:], remote[:])
	if err != nil {
		return [32]byte{}, err
	}
	secret := [32]byte(shared)
	clear(shared)
	return secret, nil
}

type transcript struct {
	chain [32]byte
	hash  [32]byte
}

var (
	standardIK = initialTranscript("Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s")
	hybridIK   = initialTranscript("Noise_IKhfs+psk2_25519+MLKEM768_ChaChaPoly_BLAKE2s")
)

func initialTranscript(name string) transcript {
	chain := blake2s.Sum256([]byte(name))
	t := transcript{chain: chain, hash: chain}
	t.mixHash([]byte("WireGuard v1 zx2c4 Jason@zx2c4.com"))
	return t
}

func begin(responder, ephemeral [32]byte, hybrid bool) transcript {
	t := standardIK
	if hybrid {
		t = hybridIK
	}
	t.mixHash(responder[:])
	t.mixHash(ephemeral[:])
	t.mixKey(ephemeral[:])
	return t
}

func publicKey(private [32]byte) [32]byte {
	key, _ := curve25519.X25519(private[:], curve25519.Basepoint)
	return [32]byte(key)
}

func newHash() hash.Hash {
	h, _ := blake2s.New256(nil)
	return h
}

func (t *transcript) mixHash(data []byte) {
	h := newHash()
	h.Write(t.hash[:])
	h.Write(data)
	h.Sum(t.hash[:0])
}

func (t *transcript) mixKey(input []byte, outputs ...*[32]byte) {
	kdf := hkdf.New(newHash, input, t.chain[:], nil)
	io.ReadFull(kdf, t.chain[:])
	for _, output := range outputs {
		io.ReadFull(kdf, output[:])
	}
}

func (t *transcript) mixDH(private, public [32]byte, outputs ...*[32]byte) error {
	shared, err := curve25519.X25519(private[:], public[:])
	if err != nil {
		return err
	}
	t.mixKey(shared, outputs...)
	clear(shared)
	return nil
}

func (t *transcript) seal(key [32]byte, counter byte, ciphertext, plaintext []byte) {
	aead, _ := chacha20poly1305.New(key[:])
	nonce := [chacha20poly1305.NonceSize]byte{4: counter}
	aead.Seal(ciphertext[:0], nonce[:], plaintext, t.hash[:])
	t.mixHash(ciphertext)
}

func (t *transcript) open(key [32]byte, counter byte, plaintext, ciphertext []byte) error {
	aead, _ := chacha20poly1305.New(key[:])
	nonce := [chacha20poly1305.NonceSize]byte{4: counter}
	_, err := aead.Open(plaintext[:0], nonce[:], ciphertext, t.hash[:])
	if err != nil {
		return err
	}
	t.mixHash(ciphertext)
	return nil
}

func (t *transcript) mixPSK(psk [32]byte) [32]byte {
	var digest, key [32]byte
	t.mixKey(psk[:], &digest, &key)
	t.mixHash(digest[:])
	return key
}

func (t transcript) split(remoteIndex uint32, initiator bool) Keys {
	var second [32]byte
	t.mixKey(nil, &second)
	firstAEAD, _ := chacha20poly1305.New(t.chain[:])
	secondAEAD, _ := chacha20poly1305.New(second[:])
	if !initiator {
		firstAEAD, secondAEAD = secondAEAD, firstAEAD
	}
	return Keys{Send: firstAEAD, Receive: secondAEAD, RemoteIndex: remoteIndex}
}
