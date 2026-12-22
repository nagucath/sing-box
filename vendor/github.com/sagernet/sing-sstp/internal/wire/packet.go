package wire

import (
	std_bufio "bufio"
	"encoding/binary"
	"net"
	"sync"

	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"
	E "github.com/sagernet/sing/common/exceptions"
	N "github.com/sagernet/sing/common/network"
)

const (
	version           = 0x10
	HeaderSize        = 4
	controlHeaderSize = 8
	MaxPacketSize     = 0x0fff
)

const (
	Data uint16 = iota
	CallConnectRequest
	CallConnectAck
	CallConnectNak
	CallConnected
	CallAbort
	CallDisconnect
	CallDisconnectAck
	EchoRequest
	EchoResponse
)

type Conn struct {
	net.Conn
	reader       *std_bufio.Reader
	writer       N.VectorisedWriter
	writeAccess  sync.Mutex
	nonce        [32]byte
	hashProtocol byte
}

func newConn(conn net.Conn) *Conn {
	return &Conn{
		Conn:   conn,
		reader: std_bufio.NewReaderSize(conn, MaxPacketSize+1),
		writer: bufio.NewVectorisedWriter(conn),
	}
}

func (c *Conn) ReadPacket(headroom int) (uint16, *buf.Buffer, error) {
	header, err := c.reader.Peek(HeaderSize)
	if err != nil {
		return 0, nil, err
	}
	if header[0] != version {
		return 0, nil, E.New("unsupported SSTP version: ", header[0])
	}
	length := int(binary.BigEndian.Uint16(header[2:])) & MaxPacketSize
	control := header[1]&1 != 0
	if length < HeaderSize {
		return 0, nil, E.New("invalid SSTP packet length: ", length)
	}
	frame, err := c.reader.Peek(length)
	if err != nil {
		return 0, nil, err
	}
	defer c.reader.Discard(length)
	var message uint16
	if control {
		if length < controlHeaderSize {
			return 0, nil, E.Cause(ErrInvalidControl, "short control header")
		}
		message = binary.BigEndian.Uint16(frame[4:])
		if message == Data || message > EchoResponse {
			return 0, nil, E.Cause(ErrInvalidControl, "unknown message type: ", message)
		}
		if message >= CallDisconnectAck && binary.BigEndian.Uint16(frame[6:]) != 0 {
			return 0, nil, E.Cause(ErrInvalidControl, "unexpected attributes in message ", message)
		}
	} else {
		frame = frame[HeaderSize:]
	}
	packet := buf.NewSize(headroom + len(frame))
	packet.Resize(headroom, len(frame))
	copy(packet.Bytes(), frame)
	return message, packet, nil
}

func prependHeader(packet *buf.Buffer) {
	header := packet.ExtendHeader(HeaderSize)
	header[0], header[1] = version, 0
	binary.BigEndian.PutUint16(header[2:], uint16(packet.Len()))
}

func (c *Conn) WriteData(packet *buf.Buffer) error {
	defer packet.Release()
	prependHeader(packet)
	return c.writeFrame(packet.Bytes())
}

func (c *Conn) WriteDataBatch(packets []*buf.Buffer) error {
	for _, packet := range packets {
		prependHeader(packet)
	}
	c.writeAccess.Lock()
	defer c.writeAccess.Unlock()
	return c.writer.WriteVectorised(packets)
}

func (c *Conn) writeFrame(frame []byte) error {
	c.writeAccess.Lock()
	defer c.writeAccess.Unlock()
	return common.Error(c.Conn.Write(frame))
}

func (c *Conn) Upstream() any {
	return c.Conn
}

func (c *Conn) FrontHeadroom() int {
	return HeaderSize
}
