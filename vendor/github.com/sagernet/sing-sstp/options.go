package sstp

import (
	"context"
	stdTLS "crypto/tls"
	"crypto/x509"
	"net/netip"
	"slices"
	"time"

	"github.com/sagernet/sing-sstp/internal/auth"
	"github.com/sagernet/sing-sstp/internal/ppp"
	"github.com/sagernet/sing-sstp/internal/wire"
	"github.com/sagernet/sing-tun/gtcpip/header"
	"github.com/sagernet/sing/common/buf"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/common/tls"
)

const (
	DefaultPort    = 443
	DefaultMTU     = 1500
	maxMTU         = wire.MaxPacketSize - wire.HeaderSize - 4
	PacketHeadroom = wire.HeaderSize + 4 + ppp.MPPEOverhead
)

var (
	ErrAuthenticationFailed = auth.ErrAuthenticationFailed
	ErrClientNotReady       = E.New("SSTP client is not ready")
)

type User = auth.User

type ClientOptions struct {
	Context                context.Context
	Logger                 logger.Logger
	Dialer                 N.Dialer
	Server                 M.Socksaddr
	Host                   string
	TLS                    tls.Config
	Username               string
	Password               string
	Identity               string
	AuthMethods            []string
	EAPTLS                 *stdTLS.Config
	MPPE                   bool
	MTU                    uint32
	IncomingPacketHeadroom func() int
	OnTunnelConfiguration  func(TunnelConfiguration) error
	OnTunnelClosed         func()
}

type ServerOptions struct {
	Context                context.Context
	Logger                 logger.Logger
	TLS                    tls.ServerConfig
	Users                  []User
	AuthMethods            []string
	ClientCAs              *x509.CertPool
	MPPE                   bool
	MTU                    uint32
	LocalAddress           []netip.Prefix
	UserAddressPools       map[string][]netip.Prefix
	DNS                    []netip.Addr
	WINS                   []netip.Addr
	Routes                 []netip.Prefix
	SearchDomains          []string
	IncomingPacketHeadroom func() int
	NewOutboundQueue       func(write func([]*buf.Buffer)) OutboundQueue
	OnRejectedPackets      func([]RejectedPacket)
}

type OutboundQueue interface {
	SetMTU(mtu uint32)
	WriteBuffers([]*buf.Buffer)
	Close() error
}

type TunnelConfiguration struct {
	MTU           uint32
	Addresses     []netip.Prefix
	Peer4         netip.Addr
	Peer6         netip.Addr
	RemoteAddress netip.Addr
	DNS           []netip.Addr
	Routes        []netip.Prefix
	SearchDomains []string
	IPv4Pending   bool
	IPv6Pending   bool
	DNSPending    bool
}

func (c TunnelConfiguration) equal(other TunnelConfiguration) bool {
	return c.MTU == other.MTU &&
		c.Peer4 == other.Peer4 && c.Peer6 == other.Peer6 &&
		c.RemoteAddress == other.RemoteAddress &&
		c.IPv4Pending == other.IPv4Pending && c.IPv6Pending == other.IPv6Pending && c.DNSPending == other.DNSPending &&
		slices.Equal(c.Addresses, other.Addresses) && slices.Equal(c.DNS, other.DNS) &&
		slices.Equal(c.Routes, other.Routes) && slices.Equal(c.SearchDomains, other.SearchDomains)
}

type ClientStatus struct {
	Ready         bool
	TerminalError error
	LastError     error
	EstablishedAt time.Time
	LocalAddress  netip.AddrPort
	RemoteAddress netip.AddrPort
	AuthMethod    string
	Configuration TunnelConfiguration
}

func tunnelMTU(mtu uint32) (uint32, error) {
	if mtu == 0 {
		return DefaultMTU, nil
	}
	if mtu < header.IPv4MinimumMTU || mtu > maxMTU {
		return 0, E.New("invalid SSTP MTU: ", mtu)
	}
	return mtu, nil
}

func (c *Client) MTU() uint32 {
	return c.options.MTU
}

func (s *Server) MTU() uint32 {
	return s.options.MTU
}
