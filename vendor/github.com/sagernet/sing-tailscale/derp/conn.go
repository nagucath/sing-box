package derp

import (
	"bufio"
	"context"
	"encoding/binary"
	"io"
	"net"
	"sync"
	"time"

	"github.com/sagernet/sing/common/buf"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
	"github.com/sagernet/sing/common/task"
)

const (
	connectTimeout = 10 * time.Second
	checkTimeout   = 5 * time.Second
	writeTimeout   = 15 * time.Second
	keepAliveTime  = 60 * time.Second
	readTimeout    = 2*keepAliveTime + writeTimeout
)

type clientHello struct {
	Version     int    `json:"version"`
	MeshKey     string `json:"meshKey,omitempty"`
	CanAckPings bool
	AppName     string `json:",omitempty"`
	IsProber    bool   `json:",omitempty"`
}

type serverHello struct {
	Version                   int `json:"version"`
	TokenBucketBytesPerSecond int `json:",omitempty"`
	TokenBucketBytesBurst     int `json:",omitempty"`
}

type frameConn struct {
	socket      net.Conn
	reader      *bufio.Reader
	writeAccess sync.Mutex
	headroom    int
}

func (c *frameConn) Close() error {
	return c.socket.Close()
}

func (c *frameConn) read() (*buf.Buffer, error) {
	header, err := c.reader.Peek(headerSize)
	if err != nil {
		return nil, err
	}
	size := binary.BigEndian.Uint32(header[1:])
	if size > uint32(maxPacketSize+2*keySize) {
		return nil, E.New("oversized DERP frame: ", size)
	}
	switch header[0] {
	case ping:
		if size != 8 {
			return nil, E.New("invalid DERP ping")
		}
	case sendPacket, recvPacket, peerGone, peerPresent, closePeer:
		if size < uint32(keySize) || size > uint32(keySize+maxPacketSize) {
			return nil, E.New("invalid DERP packet length")
		}
	case forwardPacket:
		if size < uint32(2*keySize) {
			return nil, E.New("short DERP forwarding frame")
		}
	}
	length := headerSize + int(size)
	packet := buf.NewSize(c.headroom + length)
	packet.Resize(c.headroom, 0)
	_, err = io.ReadFull(c.reader, packet.Extend(length))
	if err == nil && packet.Byte(0) == ping {
		packet.SetByte(0, pong)
		err = c.write(packet.Bytes())
	}
	if err != nil {
		packet.Release()
		return nil, err
	}
	return packet, nil
}

func (c *frameConn) write(data []byte) error {
	c.writeAccess.Lock()
	defer c.writeAccess.Unlock()
	c.socket.SetWriteDeadline(time.Now().Add(writeTimeout))
	_, err := c.socket.Write(data)
	return err
}

const queueCapacity = 128

type outbox chan *buf.Buffer

func (q outbox) enqueue(data []byte) bool {
	return q.write(buf.As(data))
}

func (q outbox) write(packet *buf.Buffer) bool {
	select {
	case q <- packet:
		return true
	default:
		packet.Release()
		return false
	}
}

func (q outbox) drain() {
	for {
		select {
		case packet := <-q:
			packet.Release()
		default:
			return
		}
	}
}

type session interface {
	read() (*buf.Buffer, error)
	writeLoop(context.Context, outbox) error
	Close() error
}

func runSession(ctx context.Context, conn session, outgoing outbox, handle func(*buf.Buffer) error) error {
	var group task.Group
	group.Append0(func(ctx context.Context) error {
		for {
			f, err := conn.read()
			if err != nil {
				return err
			}
			err = handle(f)
			if err != nil {
				return err
			}
		}
	})
	group.Append0(func(ctx context.Context) error {
		return conn.writeLoop(ctx, outgoing)
	})
	group.Cleanup(func() { conn.Close() })
	group.FastFail()
	return group.Run(ctx)
}

func reconnect(ctx context.Context, log logger.ContextLogger, name string, connect func() error) {
	delay := time.Second
	for ctx.Err() == nil {
		start := time.Now()
		err := connect()
		if err == nil || ctx.Err() != nil {
			return
		}
		log.DebugContext(ctx, E.Cause(err, "DERP ", name))
		if time.Since(start) > keepAliveTime {
			delay = time.Second
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(delay):
			delay = min(30*time.Second, 2*delay)
		}
	}
}
