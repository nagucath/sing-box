package auth

import (
	"bytes"
	"crypto/des"
	"crypto/sha1"
	"encoding/binary"
	"encoding/hex"
	"slices"
	"strings"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/sagernet/sing/common"

	"golang.org/x/crypto/md4"
)

func msCHAPPasswords(passwords []string) []string {
	var legacy []string
	for _, password := range passwords {
		if len(password) == utf8.RuneCountInString(password) {
			continue
		}
		// pppd widens the bytes of a secret as ISO-8859-1, even for UTF-8 input.
		units := make([]rune, len(password))
		for i, b := range []byte(password) {
			units[i] = rune(b)
		}
		legacy = append(legacy, string(units))
	}
	return append(slices.Clip(passwords), legacy...)
}

func ntPasswordHash(password string) []byte {
	hash := md4.New()
	encoded := utf16.Encode([]rune(password))
	data := make([]byte, 2*len(encoded))
	for i, unit := range encoded {
		binary.LittleEndian.PutUint16(data[2*i:], unit)
	}
	hash.Write(data)
	return hash.Sum(nil)
}

func desEncrypt(output, key, input []byte) {
	var expanded [8]byte
	expanded[0] = key[0]
	for i := 1; i < 7; i++ {
		expanded[i] = key[i-1]<<(8-i) | key[i]>>i
	}
	expanded[7] = key[6] << 1
	block := common.Must1(des.NewCipher(expanded[:]))
	block.Encrypt(output, input)
}

func challengeResponse(output, hash, challenge []byte) {
	var key [21]byte
	copy(key[:], hash)
	for i := range 3 {
		desEncrypt(output[8*i:], key[7*i:], challenge)
	}
}

func sha1Digest(parts ...[]byte) []byte {
	hash := sha1.New()
	for _, part := range parts {
		hash.Write(part)
	}
	return hash.Sum(nil)
}

func (p *chapProof) msCHAP(password string, challenge []byte, server bool) {
	p.result.Method = "mschap"
	p.value = make([]byte, 49)
	ntHash := ntPasswordHash(password)
	challengeResponse(p.value[24:], ntHash, challenge)
	p.value[48] = 1

	var upper [14]byte
	var lmHash [16]byte
	copy(upper[:], strings.ToUpper(password))
	for i := range 2 {
		desEncrypt(lmHash[8*i:], upper[7*i:], []byte("KGS!@#$%"))
	}
	if server {
		challengeResponse(p.value, lmHash[:], challenge)
	}

	hash := md4.New()
	hash.Write(ntHash)
	hashHash := hash.Sum(nil)
	key := sha1Digest(hashHash, hashHash, challenge)[:16]
	p.result.SendKey = key
	p.result.ReceiveKey = key
	p.result.LMKey = lmHash[:8]
	copy(p.result.HLAK[:16], key)
	copy(p.result.HLAK[16:], key)
}

func (p *chapProof) msCHAPv2(username, password string, challenge, peerChallenge []byte, server bool) {
	p.result.Method = "mschapv2"
	p.value = make([]byte, 49)
	copy(p.value, peerChallenge)
	challengeHash := sha1Digest(peerChallenge, challenge, []byte(username))[:8]
	ntHash := ntPasswordHash(password)
	ntResponse := p.value[24:48]
	challengeResponse(ntResponse, ntHash, challengeHash)

	hash := md4.New()
	hash.Write(ntHash)
	hashHash := hash.Sum(nil)
	digest := sha1Digest(hashHash, ntResponse, []byte("Magic server to client signing constant"))
	response := sha1Digest(digest, challengeHash, []byte("Pad to make it do more than one iteration"))
	p.authenticator = bytes.ToUpper(hex.AppendEncode([]byte("S="), response))

	master := sha1Digest(hashHash, ntResponse, []byte("This is the MPPE Master Key"))[:16]
	var pad1 [40]byte
	pad2 := bytes.Repeat([]byte{0xf2}, 40)
	send := sha1Digest(master, pad1[:], []byte("On the client side, this is the send key; on the server side, it is the receive key."), pad2)[:16]
	receive := sha1Digest(master, pad1[:], []byte("On the client side, this is the receive key; on the server side, it is the send key."), pad2)[:16]
	copy(p.result.HLAK[:16], send)
	copy(p.result.HLAK[16:], receive)
	if server {
		send, receive = receive, send
	}
	p.result.SendKey = send
	p.result.ReceiveKey = receive
}
