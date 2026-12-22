package ppp

import (
	"crypto/rc4"
	"crypto/sha1"
	"encoding/binary"
	"sync/atomic"

	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/buf"
)

const (
	MPPEOverhead  = 4
	mppeFlushed   = 0x8000
	mppeEncrypted = 0x1000
	mppeCountMask = 0x0fff
)

type mppeCipher struct {
	bits     uint32
	count    uint16
	key      []byte
	material []byte
	stream   *rc4.Cipher
}

func newMPPECipher(bits uint32, startKey, lmKey []byte) *mppeCipher {
	size := 16
	if bits&mppe128 == 0 {
		size = 8
		if len(lmKey) != 0 {
			startKey = lmKey
		}
	}
	material := make([]byte, 2*size+80)
	copy(material[:size], startKey)
	key := material[size+40 : 2*size+40]
	copy(key, startKey)
	for i := 2*size + 40; i < len(material); i++ {
		material[i] = 0xf2
	}
	c := &mppeCipher{bits: bits, key: key, material: material}
	c.rekey(true)
	return c
}

func (c *mppeCipher) rekey(initial bool) {
	digest := sha1.Sum(c.material)
	copy(c.key, digest[:])
	if !initial {
		interim := common.Must1(rc4.NewCipher(c.key))
		interim.XORKeyStream(c.key, c.key)
	}
	switch {
	case c.bits&mppe40 != 0:
		copy(c.key, []byte{0xd1, 0x26, 0x9e})
	case c.bits&mppe56 != 0:
		c.key[0] = 0xd1
	}
	c.stream = common.Must1(rc4.NewCipher(c.key))
}

type MPPE struct {
	cipher *mppeCipher
	reset  atomic.Bool
}

func (m *MPPE) Encrypt(protocol uint16, buffer *buf.Buffer) {
	c := m.cipher
	flags := c.count | mppeEncrypted
	// Linux ppp_mppe advances the key on a CCP reset, including when the
	// reset does not coincide with a scheduled key change.
	if c.bits&mppeStateless != 0 || m.reset.Swap(false) || c.count&0xff == 0xff {
		c.rekey(false)
		flags |= mppeFlushed
	}
	header := buffer.ExtendHeader(MPPEOverhead)
	binary.BigEndian.PutUint16(header, flags)
	binary.BigEndian.PutUint16(header[2:], protocol)
	data := buffer.Bytes()[2:]
	c.stream.XORKeyStream(data, data)
	c.count = (c.count + 1) & mppeCountMask
}

func (l *Link) decrypt(payload []byte) ([]byte, error) {
	c := l.mppe.receiver
	if c == nil || len(payload) < 3 {
		return nil, nil
	}
	header := binary.BigEndian.Uint16(payload)
	count := header & mppeCountMask
	delta := (count - c.count) & mppeCountMask
	if c.bits&mppeStateless != 0 {
		for range delta + 1 {
			c.rekey(false)
		}
	} else {
		flushed := header&mppeFlushed != 0
		changes := (c.count&0xff + delta + 1) >> 8
		if l.mppe.discard {
			if !flushed {
				return nil, nil
			}
			if count&0xff != 0xff {
				changes++
			}
			l.mppe.discard = false
		} else if delta != 0 {
			l.mppe.discard = true
			return nil, l.sendControl(CCP, resetRequest, l.ccp.nextID(), nil)
		}
		for range changes {
			c.rekey(false)
		}
		if flushed && changes == 0 {
			c.stream = common.Must1(rc4.NewCipher(c.key))
		}
	}
	c.count = (count + 1) & mppeCountMask
	data := payload[2:]
	if header&mppeEncrypted != 0 {
		c.stream.XORKeyStream(data, data)
	}
	return data, nil
}
