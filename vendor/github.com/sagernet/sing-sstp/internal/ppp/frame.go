package ppp

import (
	"encoding/binary"

	E "github.com/sagernet/sing/common/exceptions"
)

const (
	IPv4       = 0x0021
	IPv6       = 0x0057
	Compressed = 0x00fd
	IPCP       = 0x8021
	IPv6CP     = 0x8057
	CCP        = 0x80fd
	LCP        = 0xc021
	PAP        = 0xc023
	CHAP       = 0xc223
	EAP        = 0xc227
)

type Framing struct {
	pfc  bool
	acfc bool
}

func (f Framing) Header(protocol uint16) []byte {
	if protocol != LCP {
		if f.pfc && protocol < 256 {
			if f.acfc {
				return []byte{byte(protocol)}
			}
			return []byte{0xff, 3, byte(protocol)}
		}
		if f.acfc {
			return []byte{byte(protocol >> 8), byte(protocol)}
		}
	}
	return []byte{0xff, 3, byte(protocol >> 8), byte(protocol)}
}

func (l *Link) Decode(frame []byte) (uint16, []byte, error) {
	protocol, payload := parseFrame(frame)
	if protocol == Compressed {
		decrypted, err := l.decrypt(payload)
		if err != nil {
			return 0, nil, err
		}
		protocol, payload = parseFrame(decrypted)
	}
	return protocol, payload, nil
}

func parseFrame(frame []byte) (uint16, []byte) {
	if len(frame) >= 2 && frame[0] == 0xff && frame[1] == 3 {
		frame = frame[2:]
	}
	if len(frame) > 0 && frame[0]&1 != 0 {
		return uint16(frame[0]), frame[1:]
	}
	if len(frame) < 2 {
		return 0, nil
	}
	return binary.BigEndian.Uint16(frame), frame[2:]
}

const (
	configureRequest byte = iota + 1
	configureAck
	configureNak
	configureReject
	terminateRequest
	terminateAck
	codeReject
	protocolReject
	echoRequest
	echoReply
	discardRequest
	identification
	timeRemaining
)

func (l *Link) send(protocol uint16, payload []byte) error {
	if mru := l.lcpOptions.transmitMRU(); len(payload) > int(mru) {
		return E.New("PPP packet exceeds transmit MRU: ", len(payload), " > ", mru)
	}
	return l.write(protocol, payload)
}

func (l *Link) sendControl(protocol uint16, code, id byte, data []byte) error {
	packet := make([]byte, 4+len(data))
	packet[0], packet[1] = code, id
	binary.BigEndian.PutUint16(packet[2:], uint16(len(packet)))
	copy(packet[4:], data)
	return l.send(protocol, packet)
}

func (l *Link) rejectProtocol(protocol uint16, payload []byte) error {
	size := min(len(payload), l.maxReplySize()-2)
	data := make([]byte, 2+size)
	binary.BigEndian.PutUint16(data, protocol)
	copy(data[2:], payload)
	return l.sendControl(LCP, protocolReject, l.lcp.nextID(), data)
}

type option struct {
	kind  byte
	value []byte
	raw   []byte
}

func parseOptions(data []byte) ([]option, bool) {
	var options []option
	for len(data) > 0 {
		if len(data) < 2 || data[1] < 2 || int(data[1]) > len(data) {
			return nil, false
		}
		size := int(data[1])
		options = append(options, option{kind: data[0], value: data[2:size], raw: data[:size]})
		data = data[size:]
	}
	return options, true
}

func appendOption(dst []byte, kind byte, value []byte) []byte {
	dst = append(dst, kind, byte(len(value)+2))
	return append(dst, value...)
}

type response struct {
	nak    []byte
	reject []byte
}

func (r *response) reply() (byte, []byte, error) {
	if len(r.reject) != 0 {
		return configureReject, r.reject, nil
	}
	if len(r.nak) != 0 {
		return configureNak, r.nak, nil
	}
	return configureAck, nil, nil
}

func (l *Link) maxReplySize() int {
	return int(l.lcpOptions.transmitMRU()) - 4
}
