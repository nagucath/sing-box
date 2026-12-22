package tailscale

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net"
	"sync"
	"time"

	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"
	E "github.com/sagernet/sing/common/exceptions"
	N "github.com/sagernet/sing/common/network"

	"github.com/miekg/dns"
)

const (
	magicDNSQueryTimeout      = 10 * time.Second
	magicDNSStreamIdleTimeout = 45 * time.Second
	magicDNSPacketIdleTimeout = 150 * time.Millisecond
	magicDNSMaxStreamQuery    = 4096
)

type magicDNSServer struct {
	ctx    context.Context
	client *Client
}

func (c *Client) ServeMagicDNS(conn net.Conn) {
	c.magicDNS.serveStream(conn)
}

func (c *Client) ServeMagicDNSPacket(conn N.PacketConn) {
	c.magicDNS.servePacket(conn)
}

func (c *Client) DialMagicDNS(network string) (net.Conn, error) {
	clientConn, serverConn := net.Pipe()
	switch N.NetworkName(network) {
	case N.NetworkTCP:
		go c.magicDNS.serveStream(serverConn)
	case N.NetworkUDP:
		go c.magicDNS.serveDatagram(serverConn)
	default:
		return nil, E.Extend(N.ErrUnknownNetwork, network)
	}
	return clientConn, nil
}

func (s *magicDNSServer) serveStream(conn net.Conn) {
	defer conn.Close()
	var writeAccess sync.Mutex
	for {
		conn.SetReadDeadline(time.Now().Add(magicDNSStreamIdleTimeout))
		var length uint16
		err := binary.Read(conn, binary.BigEndian, &length)
		if err != nil || length > magicDNSMaxStreamQuery {
			return
		}
		query := make([]byte, length)
		_, err = io.ReadFull(conn, query)
		if err != nil {
			return
		}
		go func() {
			response := s.exchange(query, false)
			if response == nil {
				return
			}
			writeAccess.Lock()
			defer writeAccess.Unlock()
			conn.SetWriteDeadline(time.Now().Add(magicDNSStreamIdleTimeout))
			conn.Write(append(binary.BigEndian.AppendUint16(make([]byte, 0, 2+len(response)), uint16(len(response))), response...))
		}()
	}
}

func (s *magicDNSServer) serveDatagram(conn net.Conn) {
	defer conn.Close()
	buffer := make([]byte, dns.MaxMsgSize)
	for {
		n, err := conn.Read(buffer)
		if err != nil {
			return
		}
		query := bytes.Clone(buffer[:n])
		go func() {
			response := s.exchange(query, true)
			if response != nil {
				conn.Write(response)
			}
		}()
	}
}

func (s *magicDNSServer) servePacket(conn N.PacketConn) {
	var queries sync.WaitGroup
	defer conn.Close()
	defer queries.Wait()
	writer := bufio.NewNetPacketWriter(conn)
	for {
		buffer := buf.NewPacket()
		conn.SetReadDeadline(time.Now().Add(magicDNSPacketIdleTimeout))
		destination, err := conn.ReadPacket(buffer)
		if err != nil {
			buffer.Release()
			return
		}
		queries.Go(func() {
			response := s.exchange(buffer.Bytes(), true)
			buffer.Release()
			if response != nil {
				writer.WriteTo(response, destination.UDPAddr())
			}
		})
	}
}

func (s *magicDNSServer) exchange(query []byte, datagram bool) []byte {
	var message dns.Msg
	err := message.Unpack(query)
	if err != nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(s.ctx, magicDNSQueryTimeout)
	defer cancel()
	response, err := s.client.runtime.ExchangeMagicDNS(ctx, &message)
	if err != nil {
		s.client.runtime.Logger.Debug(E.Cause(err, "exchange MagicDNS query"))
		response = new(dns.Msg).SetRcode(&message, dns.RcodeServerFailure)
	}
	response.Id = message.Id
	if datagram {
		size := dns.MinMsgSize
		if edns0 := message.IsEdns0(); edns0 != nil {
			size = max(size, int(edns0.UDPSize()))
		}
		response.Truncate(size)
	}
	packed, err := response.Pack()
	if err != nil {
		return nil
	}
	return packed
}
