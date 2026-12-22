package sstp

import (
	"context"
	"errors"
	"io"
	"net/netip"
	"time"

	"github.com/sagernet/sing-sstp/internal/auth"
	"github.com/sagernet/sing-sstp/internal/ip"
	"github.com/sagernet/sing-sstp/internal/ppp"
	"github.com/sagernet/sing-sstp/internal/wire"
	"github.com/sagernet/sing/common/buf"
	E "github.com/sagernet/sing/common/exceptions"
)

const (
	negotiationTimeout = time.Minute
	helloInterval      = time.Minute
	disconnectTimeout  = 5 * time.Second
)

type network interface {
	open(*auth.Result) (ppp.NetworkOptions, error)
	discover(mtu uint32) ip.Discovery
	configure(*packetWriter, ppp.Configuration, ip.Configuration) error
	acceptSource(netip.Addr) bool
	close()
}

type call struct {
	conn          *wire.Conn
	certificate   []byte
	server        bool
	link          *ppp.Link
	reader        *packetReader
	writer        packetWriter
	network       network
	authenticated bool
	connected     bool
	configuration ppp.Configuration
	discovery     ip.Discovery
	deadline      time.Time
	echoPending   bool
}

func runCall(ctx context.Context, conn *wire.Conn, certificate []byte, authentication auth.Config, mtu uint32, reader *packetReader, network network) error {
	c := &call{
		conn:        conn,
		certificate: certificate,
		server:      authentication.Server,
		reader:      reader,
		writer:      packetWriter{conn: conn},
		network:     network,
	}
	err := c.connect(ctx)
	if err != nil {
		return err
	}
	conn.SetDeadline(time.Time{})
	if err := ctx.Err(); err != nil {
		return err
	}
	c.link = ppp.NewLink(ppp.Options{Authentication: authentication, MTU: mtu, Send: c.sendControl})
	defer c.link.Close()
	c.deadline = time.Now().Add(negotiationTimeout)
	err = c.link.Start()
	if err != nil {
		return err
	}
	err = c.loop(ctx)
	network.close()
	if ctx.Err() != nil || errors.Is(err, ppp.ErrTerminated) || errors.Is(err, ErrAuthenticationFailed) {
		conn.SetDeadline(time.Now().Add(disconnectTimeout))
		if ctx.Err() != nil {
			c.link.Terminate()
		}
		c.disconnect()
	}
	return err
}

func (c *call) connect(ctx context.Context) error {
	c.conn.SetDeadline(time.Now().Add(negotiationTimeout))
	if err := ctx.Err(); err != nil {
		return err
	}
	if !c.server {
		err := c.conn.WriteControl(wire.CallConnectRequest)
		if err != nil {
			return err
		}
	}
	for retries := 0; ; retries++ {
		message, packet, err := c.conn.ReadPacket(0)
		if err != nil {
			if errors.Is(err, wire.ErrInvalidControl) {
				c.conn.WriteStatus(wire.CallAbort, 0, wire.StatusInvalidFrame)
			}
			return err
		}
		switch {
		case c.server && message == wire.CallConnectRequest:
			err = c.conn.CheckRequest(packet)
			packet.Release()
			if errors.Is(err, wire.ErrRequestRejected) && retries < 3 {
				continue
			}
			if err == nil {
				err = c.conn.WriteControl(wire.CallConnectAck)
			} else if errors.Is(err, wire.ErrRequestRejected) {
				c.conn.WriteStatus(wire.CallAbort, 0, wire.StatusRetryCountExceeded)
			} else if errors.Is(err, wire.ErrInvalidControl) {
				c.conn.WriteStatus(wire.CallAbort, 0, wire.StatusInvalidFrame)
			}
		case !c.server && message == wire.CallConnectAck:
			err = c.conn.CheckAck(packet)
			packet.Release()
			if err != nil {
				c.conn.WriteStatus(wire.CallAbort, 0, wire.StatusInvalidFrame)
			}
		case !c.server && message == wire.CallConnectNak:
			err = wire.StatusError(packet)
			packet.Release()
			c.conn.WriteControl(wire.CallAbort)
		default:
			err = c.control(message, packet)
			packet.Release()
		}
		return err
	}
}

func (c *call) disconnect() {
	if c.conn.WriteControl(wire.CallDisconnect) != nil {
		return
	}
	for {
		message, packet, err := c.conn.ReadPacket(0)
		if err != nil {
			return
		}
		packet.Release()
		switch message {
		case wire.CallDisconnect:
			c.conn.WriteControl(wire.CallDisconnectAck)
			return
		case wire.CallAbort, wire.CallDisconnectAck:
			return
		}
	}
}

func (c *call) loop(ctx context.Context) error {
	var readDeadline time.Time
	for {
		next := c.deadline
		if due := c.link.Deadline(); !due.IsZero() && due.Before(next) {
			next = due
		}
		if c.discovery != nil {
			if due := c.discovery.Deadline(); !due.IsZero() && due.Before(next) {
				next = due
			}
		}
		now := time.Now()
		if !next.After(now) {
			err := c.tick(now)
			if err != nil {
				return err
			}
			continue
		}
		if next.Before(readDeadline) || !readDeadline.After(now) {
			c.conn.SetReadDeadline(next)
			readDeadline = next
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		message, packet, err := c.conn.ReadPacket(c.reader.headroom())
		if err != nil {
			if E.IsTimeout(err) {
				continue
			}
			if errors.Is(err, wire.ErrInvalidControl) {
				c.conn.WriteStatus(wire.CallAbort, 0, wire.StatusInvalidFrame)
			}
			return err
		}
		if c.connected {
			c.resetEcho()
		}
		if message == wire.Data {
			err = c.receive(ctx, packet)
		} else {
			err = c.control(message, packet)
			packet.Release()
		}
		if err != nil {
			return err
		}
	}
}

func (c *call) control(message uint16, packet *buf.Buffer) error {
	switch message {
	case wire.CallAbort:
		c.conn.WriteControl(wire.CallAbort)
		return wire.StatusError(packet)
	case wire.CallDisconnect:
		c.conn.WriteControl(wire.CallDisconnectAck)
		if err := wire.StatusError(packet); err != nil {
			return err
		}
		return io.EOF
	case wire.EchoRequest:
		if c.link != nil {
			return c.conn.WriteControl(wire.EchoResponse)
		}
	case wire.EchoResponse:
		if c.link != nil {
			return nil
		}
	case wire.CallConnected:
		if c.server && c.authenticated && !c.connected {
			err := c.conn.VerifyConnected(packet, c.certificate, c.link.Authenticated().HLAK[:])
			if err != nil {
				c.conn.WriteStatus(wire.CallAbort, wire.AttributeCryptoBinding, wire.StatusUnsupportedValue)
				return err
			}
			c.connected = true
			c.resetEcho()
			return c.updateNetwork()
		}
	}
	c.conn.WriteStatus(wire.CallAbort, 0, wire.StatusUnexpectedFrame)
	return E.New("unexpected SSTP message: ", message)
}

func (c *call) resetEcho() {
	c.deadline = time.Now().Add(helloInterval)
	c.echoPending = false
	c.conn.SetWriteDeadline(c.deadline.Add(helloInterval))
}

func (c *call) tick(now time.Time) error {
	if !c.deadline.After(now) {
		if !c.connected {
			c.conn.WriteStatus(wire.CallAbort, 0, wire.StatusTimeout)
			return E.New("SSTP call negotiation timed out")
		}
		if c.echoPending {
			return E.New("SSTP echo timed out")
		}
		c.echoPending = true
		c.deadline = now.Add(helloInterval)
		return c.conn.WriteControl(wire.EchoRequest)
	}
	if due := c.link.Deadline(); !due.IsZero() && !due.After(now) {
		err := c.link.Tick(now)
		if err != nil {
			return err
		}
		return c.updateNetwork()
	}
	packet := c.discovery.Tick(now)
	if packet != nil {
		_, err := c.writer.write([]*buf.Buffer{packetBuffer(packet)})
		if err != nil {
			return err
		}
	}
	return c.network.configure(&c.writer, c.configuration, c.discovery.Configuration())
}

func (c *call) sendControl(protocol uint16, payload []byte) error {
	header := c.link.Framing().Header(protocol)
	packet := buf.NewSize(wire.HeaderSize + len(header) + len(payload))
	packet.Resize(wire.HeaderSize, 0)
	copy(packet.Extend(len(header)), header)
	copy(packet.Extend(len(payload)), payload)
	return c.conn.WriteData(packet)
}
