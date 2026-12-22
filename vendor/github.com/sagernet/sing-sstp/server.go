package sstp

import (
	"context"
	"crypto/tls"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/sagernet/sing-sstp/internal/auth"
	"github.com/sagernet/sing-sstp/internal/ip"
	"github.com/sagernet/sing-sstp/internal/ppp"
	"github.com/sagernet/sing-sstp/internal/wire"
	"github.com/sagernet/sing-tun/gtcpip/header"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/buf"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
)

type Server struct {
	packetReader
	options        ServerOptions
	authentication auth.Config
	pool           *ip.Pool
	cancel         context.CancelFunc
	group          sync.WaitGroup
	access         sync.RWMutex
	peers          map[netip.Addr]*peer
}

func NewServer(options ServerOptions) (*Server, error) {
	if options.TLS == nil {
		return nil, E.New("missing SSTP TLS configuration")
	}
	var err error
	options.MTU, err = tunnelMTU(options.MTU)
	if err != nil {
		return nil, err
	}
	if options.Logger == nil {
		options.Logger = logger.NOP()
	}
	authentication := auth.Config{
		Server:  true,
		Users:   options.Users,
		Methods: options.AuthMethods,
		EAPTLS:  &tls.Config{ClientCAs: options.ClientCAs},
	}
	err = authentication.Validate()
	if err != nil {
		return nil, err
	}
	pool, err := ip.NewPool(options.LocalAddress, options.UserAddressPools)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(options.Context)
	return &Server{
		packetReader:   newPacketReader(ctx, options.IncomingPacketHeadroom),
		options:        options,
		authentication: authentication,
		pool:           pool,
		cancel:         cancel,
		peers:          make(map[netip.Addr]*peer),
	}, nil
}

func (s *Server) Start(listener net.Listener) error {
	context.AfterFunc(s.ctx, func() { listener.Close() })
	s.group.Go(func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				if !E.IsClosedOrCanceled(err) {
					s.options.Logger.Error(E.Cause(err, "accept SSTP connection"))
				}
				s.cancel()
				return
			}
			s.group.Go(func() {
				err := s.serve(conn)
				if err != nil && s.ctx.Err() == nil && !E.IsClosed(err) {
					s.options.Logger.Debug(E.Cause(err, "SSTP connection from ", conn.RemoteAddr()))
				}
			})
		}
	})
	return nil
}

func (s *Server) Close() error {
	s.cancel()
	s.group.Wait()
	s.drain()
	return nil
}

func (s *Server) serve(conn net.Conn) error {
	defer conn.Close()
	tlsConn, tlsConfig, err := s.handshake(conn)
	if err != nil {
		return E.Cause(err, "TLS handshake")
	}
	tlsConn.SetDeadline(time.Now().Add(negotiationTimeout))
	stop := context.AfterFunc(s.ctx, func() { tlsConn.SetDeadline(time.Now()) })
	defer stop()
	stream, err := wire.ServerHandshake(tlsConn)
	if err != nil {
		return err
	}
	certificate := tlsConfig.Certificates[0]
	authConfig := s.authentication
	authConfig.EAPTLS = &tls.Config{
		Time:         tlsConfig.Time,
		ClientCAs:    s.options.ClientCAs,
		Certificates: tlsConfig.Certificates,
	}
	return runCall(s.ctx, stream, certificate.Certificate[0], authConfig, s.options.MTU, &s.packetReader, &peer{server: s})
}

type peer struct {
	server    *Server
	username  string
	lease     ip.Lease
	queue     OutboundQueue
	addresses []netip.Prefix
	aliases   []netip.Addr
}

func (p *peer) open(result *auth.Result) (ppp.NetworkOptions, error) {
	p.username = result.Username
	lease, err := p.server.pool.Acquire(p.username)
	if err != nil {
		return ppp.NetworkOptions{}, err
	}
	p.lease = lease
	options := p.server.options
	return ppp.NetworkOptions{
		IPv4:   lease.Peer4.IsValid(),
		IPv6:   lease.Peer6.IsValid(),
		MPPE:   options.MPPE,
		Local4: lease.Local4,
		Peer4:  lease.Peer4,
		Local6: lease.Local6,
		Peer6:  lease.Peer6,
		DNS:    options.DNS,
		WINS:   options.WINS,
	}, nil
}

func (p *peer) discover(mtu uint32) ip.Discovery {
	options := p.server.options
	return ip.NewRouter(p.server.pool, p.lease, mtu, options.DNS, options.WINS, options.Routes, options.SearchDomains)
}

func (p *peer) configure(writer *packetWriter, link ppp.Configuration, config ip.Configuration) error {
	s := p.server
	if p.queue == nil {
		p.queue = s.options.NewOutboundQueue(func(packets []*buf.Buffer) {
			rejected, err := writer.write(packets)
			if len(rejected) > 0 {
				s.options.OnRejectedPackets(rejected)
			}
			if err != nil && !E.IsClosedOrCanceled(err) {
				s.options.Logger.Debug(E.Cause(err, "write SSTP packets to ", writer.conn.RemoteAddr()))
			}
		})
		s.options.Logger.Info("SSTP connection from ", writer.conn.RemoteAddr(), " as ", p.username, ", addresses ", strings.Join(common.Map(config.Addresses, netip.Prefix.String), " "))
	}
	p.queue.SetMTU(link.MTU)
	if slices.Equal(p.addresses, config.Addresses) {
		return nil
	}
	s.access.Lock()
	for _, prefix := range p.addresses {
		delete(s.peers, prefix.Addr())
	}
	p.addresses = config.Addresses
	for _, prefix := range p.addresses {
		s.peers[prefix.Addr()] = p
	}
	s.access.Unlock()
	return nil
}

func (p *peer) acceptSource(source netip.Addr) bool {
	if source.Is4() {
		return source == p.lease.Peer4
	}
	if source == p.lease.Peer6 || p.server.lookup(source) == p {
		return true
	}
	if !p.server.pool.ClaimIPv6(p.lease, source) {
		return false
	}
	p.server.access.Lock()
	p.server.peers[source] = p
	p.aliases = append(p.aliases, source)
	p.server.access.Unlock()
	return true
}

func (p *peer) close() {
	s := p.server
	s.access.Lock()
	for _, prefix := range p.addresses {
		delete(s.peers, prefix.Addr())
	}
	for _, address := range p.aliases {
		delete(s.peers, address)
	}
	s.access.Unlock()
	common.Close(p.queue)
	s.pool.Release(p.lease)
}

func (s *Server) lookup(address netip.Addr) *peer {
	s.access.RLock()
	defer s.access.RUnlock()
	return s.peers[address]
}

func (s *Server) Contains(address netip.Addr) bool {
	return s.lookup(address) != nil
}

func (s *Server) AuthenticatedUsername(address netip.Addr) string {
	if p := s.lookup(address); p != nil {
		return p.username
	}
	return ""
}

func (s *Server) RouteOutbound(destination netip.Addr) OutboundQueue {
	if p := s.lookup(destination); p != nil {
		return p.queue
	}
	return nil
}

func (s *Server) WriteDataPacketsByDestination(packets [][]byte) {
	s.WriteDataPacketBuffersByDestination(common.Map(packets, packetBuffer))
}

func (s *Server) WriteDataPacketBuffersByDestination(packets []*buf.Buffer) {
	var rejected []RejectedPacket
	for len(packets) > 0 {
		packet := packets[0]
		_, destination := header.IPAddresses(packet.Bytes())
		p := s.lookup(destination)
		if p == nil {
			rejected = append(rejected, RejectedPacket{Packet: slices.Clone(packet.Bytes()), Reason: PacketRejectNoRoute})
			packet.Release()
			packets = packets[1:]
			continue
		}
		count := 1
		for count < len(packets) {
			_, next := header.IPAddresses(packets[count].Bytes())
			if next != destination {
				break
			}
			count++
		}
		p.queue.WriteBuffers(packets[:count])
		packets = packets[count:]
	}
	if len(rejected) > 0 {
		s.options.OnRejectedPackets(rejected)
	}
}
