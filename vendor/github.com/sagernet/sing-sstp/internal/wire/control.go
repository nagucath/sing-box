package wire

import (
	"crypto/rand"
	"encoding/binary"

	"github.com/sagernet/sing/common/buf"
	E "github.com/sagernet/sing/common/exceptions"
)

const (
	attributeProtocolID byte = 1 + iota
	AttributeStatusInfo
	AttributeCryptoBinding
	attributeCryptoBindingRequest
)

const (
	statusNoError uint32 = iota
	statusDuplicateAttribute
	statusUnrecognizedAttribute
	statusInvalidLength
	StatusUnsupportedValue
	StatusUnexpectedFrame
	StatusRetryCountExceeded
	StatusInvalidFrame
	StatusTimeout
	StatusUnexpectedAttribute
	statusMissingAttribute
	statusUnexpectedStatus
)

var (
	ErrRequestRejected = E.New("SSTP connect request rejected")
	ErrInvalidControl  = E.New("invalid SSTP control packet")
)

type attribute struct {
	id    byte
	value []byte
}

func controlPacket(message uint16, attributes ...attribute) []byte {
	length := controlHeaderSize
	for _, attr := range attributes {
		length += 4 + len(attr.value)
	}
	frame := make([]byte, length)
	frame[0], frame[1] = version, 1
	binary.BigEndian.PutUint16(frame[2:], uint16(length))
	binary.BigEndian.PutUint16(frame[4:], message)
	binary.BigEndian.PutUint16(frame[6:], uint16(len(attributes)))
	data := frame[controlHeaderSize:]
	for _, attr := range attributes {
		size := 4 + len(attr.value)
		data[1] = attr.id
		binary.BigEndian.PutUint16(data[2:], uint16(size))
		copy(data[4:], attr.value)
		data = data[size:]
	}
	return frame
}

func parseAttributes(packet *buf.Buffer) ([]attribute, error) {
	frame := packet.Bytes()
	data := frame[controlHeaderSize:]
	var attributes []attribute
	for range binary.BigEndian.Uint16(frame[6:]) {
		if len(data) < 4 {
			return nil, E.Cause(ErrInvalidControl, "missing SSTP attribute")
		}
		length := int(binary.BigEndian.Uint16(data[2:])) & MaxPacketSize
		if length < 4 || length > len(data) {
			return nil, E.Cause(ErrInvalidControl, "invalid SSTP attribute length: ", length)
		}
		attributes = append(attributes, attribute{data[1], data[4:length]})
		data = data[length:]
	}
	return attributes, nil
}

func (c *Conn) WriteControl(message uint16) error {
	switch message {
	case CallConnectRequest:
		return c.writeFrame(controlPacket(message, attribute{attributeProtocolID, []byte{0, 1}}))
	case CallConnectAck:
		rand.Read(c.nonce[:])
		request := make([]byte, 36)
		request[3] = hashSHA1 | hashSHA256
		copy(request[4:], c.nonce[:])
		return c.writeFrame(controlPacket(message, attribute{attributeCryptoBindingRequest, request}))
	default:
		return c.writeFrame(controlPacket(message))
	}
}

func statusAttribute(id byte, status uint32, proposed []byte) attribute {
	value := make([]byte, 8+min(len(proposed), 64))
	value[3] = id
	binary.BigEndian.PutUint32(value[4:], status)
	copy(value[8:], proposed)
	return attribute{AttributeStatusInfo, value}
}

func (c *Conn) WriteStatus(message uint16, id byte, status uint32) error {
	return c.writeFrame(controlPacket(message, statusAttribute(id, status, nil)))
}

func (c *Conn) CheckRequest(packet *buf.Buffer) error {
	attributes, err := parseAttributes(packet)
	if err != nil {
		return err
	}
	var seen [256]bool
	var rejected []attribute
	for _, attr := range attributes {
		var status uint32
		switch {
		case seen[attr.id]:
			status = statusDuplicateAttribute
		case attr.id == attributeProtocolID:
			if len(attr.value) != 2 {
				status = statusInvalidLength
			} else if binary.BigEndian.Uint16(attr.value) != 1 {
				status = StatusUnsupportedValue
			}
		case attr.id == AttributeStatusInfo:
			_, code, valid := decodeStatus(attr.value)
			if !valid {
				status = statusInvalidLength
			} else if code != statusNoError {
				status = statusUnexpectedStatus
			}
		default:
			status = statusUnrecognizedAttribute
			attr.value = nil
		}
		seen[attr.id] = true
		if status != statusNoError {
			rejected = append(rejected, statusAttribute(attr.id, status, attr.value))
		}
	}
	if !seen[attributeProtocolID] {
		rejected = append(rejected, statusAttribute(attributeProtocolID, statusMissingAttribute, nil))
	}
	if len(rejected) == 0 {
		return nil
	}
	response := controlPacket(CallConnectNak, rejected...)
	if len(response) > MaxPacketSize {
		return ErrInvalidControl
	}
	err = c.writeFrame(response)
	if err != nil {
		return err
	}
	return ErrRequestRejected
}

func StatusError(packet *buf.Buffer) error {
	attributes, err := parseAttributes(packet)
	if err != nil {
		return err
	}
	for _, attr := range attributes {
		if attr.id == AttributeStatusInfo {
			err = parseStatus(attr.value)
			if err != nil {
				return err
			}
		}
	}
	switch binary.BigEndian.Uint16(packet.Bytes()[4:]) {
	case CallAbort:
		return E.New("peer aborted SSTP call")
	case CallConnectNak:
		return E.New("peer rejected SSTP connect request")
	}
	return nil
}

func decodeStatus(value []byte) (id byte, status uint32, valid bool) {
	// sorz/sstp-server sends just the status code in CALL_ABORT.
	if len(value) == 4 {
		return 0, binary.BigEndian.Uint32(value), true
	}
	if len(value) < 8 {
		return 0, 0, false
	}
	return value[3], binary.BigEndian.Uint32(value[4:]), true
}

func parseStatus(value []byte) error {
	id, status, valid := decodeStatus(value)
	if !valid {
		return E.Cause(ErrInvalidControl, "short SSTP status")
	}
	if status == statusNoError {
		return nil
	}
	reasons := [...]string{
		statusDuplicateAttribute:    "duplicate attribute",
		statusUnrecognizedAttribute: "unrecognized attribute",
		statusInvalidLength:         "invalid attribute length",
		StatusUnsupportedValue:      "unsupported value",
		StatusUnexpectedFrame:       "unexpected frame",
		StatusRetryCountExceeded:    "retry count exceeded",
		StatusInvalidFrame:          "invalid frame",
		StatusTimeout:               "negotiation timeout",
		StatusUnexpectedAttribute:   "unexpected attribute",
		statusMissingAttribute:      "missing required attribute",
		statusUnexpectedStatus:      "unexpected status",
	}
	var err error
	if status < uint32(len(reasons)) {
		err = E.New("SSTP peer reported ", reasons[status])
	} else {
		err = E.New("SSTP peer status ", status)
	}
	if id != 0 {
		return E.Extend(err, "attribute ", id)
	}
	return err
}
