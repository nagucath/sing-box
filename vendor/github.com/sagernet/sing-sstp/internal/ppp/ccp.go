package ppp

import "encoding/binary"

const (
	optionMPPE    = 18
	mppeStateless = 1 << 24
	mppe56        = 1 << 7
	mppe128       = 1 << 6
	mppe40        = 1 << 5
	resetRequest  = 14
	resetAck      = 15
)

type ccp struct {
	sendKey     []byte
	receiveKey  []byte
	lmKey       []byte
	sendBits    uint32
	receiveBits uint32
	sender      *MPPE
	receiver    *mppeCipher
	discard     bool
}

func (c *ccp) available() bool {
	return len(c.sendKey) != 0 && len(c.receiveKey) != 0
}

func (c *ccp) requested() bool {
	return c.receiveBits != 0 || c.sendBits != 0
}

func selectMPPE(bits uint32) uint32 {
	for _, strength := range []uint32{mppe128, mppe56, mppe40} {
		if bits&strength != 0 {
			return bits&mppeStateless | strength
		}
	}
	return 0
}

func (c *ccp) prepare(options []option, active bool) {
	c.receiveBits = 0
	if !c.available() {
		return
	}
	if active {
		c.receiveBits = mppeStateless | mppe128
		return
	}
	for _, opt := range options {
		if opt.kind == optionMPPE && len(opt.value) == 4 {
			c.receiveBits = selectMPPE(binary.BigEndian.Uint32(opt.value))
			return
		}
	}
}

func (c *ccp) request() []byte {
	if c.receiveBits == 0 {
		return nil
	}
	return appendOption(nil, optionMPPE, binary.BigEndian.AppendUint32(nil, c.receiveBits))
}

func (c *ccp) check(options []option) (byte, []byte, error) {
	var reply response
	c.sendBits = 0
	for _, opt := range options {
		if opt.kind != optionMPPE || len(opt.value) != 4 || !c.available() || c.sendBits != 0 {
			reply.reject = append(reply.reject, opt.raw...)
			continue
		}
		bits := binary.BigEndian.Uint32(opt.value)
		c.sendBits = selectMPPE(bits)
		if bits != c.sendBits {
			reply.nak = appendOption(reply.nak, optionMPPE, binary.BigEndian.AppendUint32(nil, c.sendBits))
		}
	}
	return reply.reply()
}

func (c *ccp) adjust(code byte, options []option) error {
	if code == configureNak {
		c.prepare(options, false)
	} else {
		c.receiveBits = 0
	}
	return nil
}

func (c *ccp) open() {
	if c.sendBits != 0 {
		c.sender = &MPPE{cipher: newMPPECipher(c.sendBits, c.sendKey, c.lmKey)}
	}
	if c.receiveBits != 0 {
		c.receiver = newMPPECipher(c.receiveBits, c.receiveKey, c.lmKey)
	}
}

func (c *ccp) close() {
	c.sender = nil
	c.receiver = nil
	c.discard = false
}

func (l *Link) handleReset(code, id byte) error {
	if code == resetRequest && l.mppe.sender != nil {
		l.mppe.sender.reset.Store(true)
		return l.sendControl(CCP, resetAck, id, nil)
	}
	return nil
}

func (l *Link) MPPE() *MPPE {
	return l.mppe.sender
}
