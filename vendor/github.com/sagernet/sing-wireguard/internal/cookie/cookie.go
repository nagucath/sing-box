package cookie

import (
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"encoding/binary"
	"time"

	"github.com/sagernet/sing/common"

	"golang.org/x/crypto/blake2s"
	"golang.org/x/crypto/chacha20poly1305"
)

const (
	TypeReply = 3
	ReplySize = 64

	macSize  = blake2s.Size128
	lifetime = 2 * time.Minute
)

type keys struct {
	mac1  [32]byte
	reply cipher.AEAD
}

func deriveKeys(public [32]byte) keys {
	reply := blake2s.Sum256(append([]byte("cookie--"), public[:]...))
	return keys{
		mac1:  blake2s.Sum256(append([]byte("mac1----"), public[:]...)),
		reply: common.Must1(chacha20poly1305.NewX(reply[:])),
	}
}

func mac(key, data []byte) (result [macSize]byte) {
	h := common.Must1(blake2s.New128(key))
	h.Write(data)
	h.Sum(result[:0])
	return
}

type Checker struct {
	keys
	secret   [32]byte
	rotateAt time.Time
	limiter  limiter
}

func NewChecker(localPublic [32]byte) *Checker {
	return &Checker{keys: deriveKeys(localPublic)}
}

func (c *Checker) Check(packet, source []byte, underLoad bool) (accepted bool, reply []byte) {
	if len(packet) < 8+2*macSize {
		return false, nil
	}
	first, second := len(packet)-2*macSize, len(packet)-macSize
	mac1 := mac(c.mac1[:], packet[:first])
	if !hmac.Equal(mac1[:], packet[first:second]) {
		return false, nil
	}
	if !underLoad {
		return true, nil
	}
	now := time.Now()
	if !now.Before(c.rotateAt) {
		rand.Read(c.secret[:])
		c.rotateAt = now.Add(lifetime)
	}
	cookie := mac(c.secret[:], source)
	mac2 := mac(cookie[:], packet[:second])
	if hmac.Equal(mac2[:], packet[second:]) {
		return c.limiter.allow(source, now), nil
	}
	reply = make([]byte, 32, ReplySize)
	binary.LittleEndian.PutUint32(reply, TypeReply)
	copy(reply[4:8], packet[4:8])
	nonce := reply[8:32]
	rand.Read(nonce)
	return false, c.reply.Seal(reply, nonce, cookie[:], mac1[:])
}

type Generator struct {
	keys
	pending  bool
	sender   uint32
	lastMAC1 [macSize]byte
	cookie   [macSize]byte
	expires  time.Time
}

func NewGenerator(peerPublic [32]byte) *Generator {
	return &Generator{keys: deriveKeys(peerPublic)}
}

func (g *Generator) AddMACs(packet []byte) {
	first, second := len(packet)-2*macSize, len(packet)-macSize
	mac1 := mac(g.mac1[:], packet[:first])
	copy(packet[first:second], mac1[:])
	g.pending = true
	g.sender = binary.LittleEndian.Uint32(packet[4:8])
	g.lastMAC1 = mac1
	if time.Now().Before(g.expires) {
		mac2 := mac(g.cookie[:], packet[:second])
		copy(packet[second:], mac2[:])
	} else {
		clear(packet[second:])
	}
}

func (g *Generator) ConsumeReply(packet []byte) bool {
	if len(packet) != ReplySize || binary.LittleEndian.Uint32(packet) != TypeReply {
		return false
	}
	if !g.pending || binary.LittleEndian.Uint32(packet[4:8]) != g.sender {
		return false
	}
	cookie, err := g.reply.Open(nil, packet[8:32], packet[32:], g.lastMAC1[:])
	if err != nil {
		return false
	}
	g.pending = false
	g.cookie = [macSize]byte(cookie)
	g.expires = time.Now().Add(lifetime)
	return true
}
