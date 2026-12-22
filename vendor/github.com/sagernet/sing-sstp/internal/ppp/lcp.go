package ppp

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"slices"

	"github.com/sagernet/sing-sstp/internal/auth"
	"github.com/sagernet/sing-tun/gtcpip/header"
	E "github.com/sagernet/sing/common/exceptions"
)

const (
	optionMRU            = 1
	optionAsyncMap       = 2
	optionAuthentication = 3
	optionMagic          = 5
	optionPFC            = 7
	optionACFC           = 8

	defaultMRU = 1500
)

type lcpOptions struct {
	server         bool
	methods        [][]byte
	authentication []byte
	maxMTU         uint16
	localMRU       uint16
	peerMRU        uint16
	magic          [4]byte
	localFraming   Framing
	peerFraming    Framing
}

func (o *lcpOptions) init(config *auth.Config, mtu uint32) {
	*o = lcpOptions{
		server:       config.Server,
		methods:      slices.Clone(config.Options()),
		maxMTU:       uint16(mtu),
		localMRU:     uint16(mtu),
		peerMRU:      defaultMRU,
		magic:        randomMagic(),
		localFraming: Framing{pfc: true, acfc: true},
	}
	if o.server && len(o.methods) > 0 {
		o.authentication = o.methods[0]
	}
}

func (o *lcpOptions) mtu() uint16 {
	mru := o.localMRU
	if mru == 0 {
		mru = defaultMRU
	}
	return min(o.maxMTU, mru, o.peerMRU)
}

func (o *lcpOptions) transmitMRU() uint16 {
	return min(o.peerMRU, max(defaultMRU, o.maxMTU))
}

func randomMagic() [4]byte {
	var magic [4]byte
	for magic == [4]byte{} {
		rand.Read(magic[:])
	}
	return magic
}

func (o *lcpOptions) request() []byte {
	var data []byte
	if o.localMRU != 0 {
		data = appendOption(data, optionMRU, binary.BigEndian.AppendUint16(nil, o.localMRU))
	}
	if o.server && o.authentication != nil {
		data = appendOption(data, optionAuthentication, o.authentication)
	}
	if o.magic != [4]byte{} {
		data = appendOption(data, optionMagic, o.magic[:])
	}
	if o.localFraming.pfc {
		data = appendOption(data, optionPFC, nil)
	}
	if o.localFraming.acfc {
		data = appendOption(data, optionACFC, nil)
	}
	return data
}

func (o *lcpOptions) check(options []option) (byte, []byte, error) {
	var reply response
	var framing Framing
	var authentication []byte
	mru := uint16(defaultMRU)
	for _, opt := range options {
		switch {
		case opt.kind == optionMRU && len(opt.value) == 2:
			mru = binary.BigEndian.Uint16(opt.value)
			if mru < header.IPv4MinimumMTU {
				reply.nak = appendOption(reply.nak, optionMRU, binary.BigEndian.AppendUint16(nil, o.maxMTU))
			}
		case opt.kind == optionAsyncMap && len(opt.value) == 4:
		case opt.kind == optionAuthentication && !o.server && len(o.methods) > 0 && authentication == nil:
			for _, method := range o.methods {
				if bytes.Equal(method, opt.value) {
					authentication = method
					break
				}
			}
			if authentication == nil {
				reply.nak = appendOption(reply.nak, optionAuthentication, o.methods[0])
			}
		case opt.kind == optionMagic && len(opt.value) == 4:
			if [4]byte(opt.value) == o.magic || [4]byte(opt.value) == [4]byte{} {
				suggestion := randomMagic()
				reply.nak = appendOption(reply.nak, optionMagic, suggestion[:])
			}
		case opt.kind == optionPFC && len(opt.value) == 0:
			framing.pfc = true
		case opt.kind == optionACFC && len(opt.value) == 0:
			framing.acfc = true
		default:
			reply.reject = append(reply.reject, opt.raw...)
		}
	}
	if len(reply.nak) == 0 && len(reply.reject) == 0 {
		o.peerFraming = framing
		o.peerMRU = mru
		if !o.server {
			o.authentication = authentication
		}
	}
	return reply.reply()
}

func (o *lcpOptions) adjust(code byte, options []option) error {
	for _, opt := range options {
		switch opt.kind {
		case optionMRU:
			if code == configureReject {
				o.localMRU = 0
			} else if len(opt.value) == 2 {
				suggestion := binary.BigEndian.Uint16(opt.value)
				if suggestion >= header.IPv4MinimumMTU && suggestion <= max(o.maxMTU, defaultMRU) {
					o.localMRU = suggestion
				}
			}
		case optionAuthentication:
			if !o.server || o.authentication == nil {
				continue
			}
			o.methods = slices.DeleteFunc(o.methods, func(method []byte) bool {
				return bytes.Equal(method, o.authentication)
			})
			if len(o.methods) == 0 {
				return E.Extend(auth.ErrAuthenticationFailed, "no common authentication method")
			}
			o.authentication = o.methods[0]
			if code == configureNak {
				for _, method := range o.methods {
					if bytes.Equal(method, opt.value) {
						o.authentication = method
						break
					}
				}
			}
		case optionMagic:
			if code == configureReject {
				o.magic = [4]byte{}
			} else {
				o.magic = randomMagic()
			}
		case optionPFC:
			o.localFraming.pfc = false
		case optionACFC:
			o.localFraming.acfc = false
		}
	}
	return nil
}
