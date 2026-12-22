package h3c

import (
	"encoding/binary"
	"fmt"
	"io"
)

const (
	h3cData              = 1
	h3cHeartbeat         = 2
	h3cHeartbeatRequest  = 1
	h3cHeartbeatResponse = 2
)

type h3cFrame struct {
	kind, subtype byte
	payload       []byte
}

func readH3CFrame(reader io.Reader) (h3cFrame, error) {
	var header [4]byte
	if _, err := io.ReadFull(reader, header[:]); err != nil {
		return h3cFrame{}, err
	}
	frame := h3cFrame{kind: header[0], subtype: header[1], payload: make([]byte, int(binary.BigEndian.Uint16(header[2:])))}
	if _, err := io.ReadFull(reader, frame.payload); err != nil {
		return h3cFrame{}, err
	}
	return frame, nil
}

func writeH3CFrame(writer io.Writer, kind, subtype byte, payload []byte) error {
	if len(payload) > 65535 {
		return fmt.Errorf("%w: payload exceeds 65535 bytes", ErrInvalidFrame)
	}
	frame := make([]byte, 4+len(payload))
	frame[0], frame[1] = kind, subtype
	binary.BigEndian.PutUint16(frame[2:], uint16(len(payload)))
	copy(frame[4:], payload)
	for len(frame) != 0 {
		n, err := writer.Write(frame)
		if err != nil {
			return err
		}
		if n <= 0 || n > len(frame) {
			return io.ErrShortWrite
		}
		frame = frame[n:]
	}
	return nil
}

func validH3CIPv4(packet []byte) bool {
	if len(packet) < 20 || packet[0]>>4 != 4 {
		return false
	}
	header := int(packet[0]&15) * 4
	return header >= 20 && header <= len(packet) && int(binary.BigEndian.Uint16(packet[2:4])) == len(packet)
}
