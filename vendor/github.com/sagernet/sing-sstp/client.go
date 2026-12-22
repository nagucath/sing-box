package sstp

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-sstp/internal/auth"
	"github.com/sagernet/sing-sstp/internal/ip"
	"github.com/sagernet/sing-sstp/internal/ppp"
	"github.com/sagernet/sing-sstp/internal/wire"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/buf"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/common/tls"
)

type Client struct {
	packetReader
	options        ClientOptions
	authentication auth.Config
	cancel         context.CancelFunc
	group          sync.WaitGroup
	writer         atomic.Pointer[packetWriter]
	access         sync.Mutex
	status         ClientStatus
	updated        chan struct{}
	suspended      bool
	cancelAttempt  context.CancelFunc
}

func NewClient(options ClientOptions) (*Client, error) {
	if !options.Server.IsValid() {
		return nil, E.New("missing SSTP server")
	}
	if options.TLS == nil {
		return nil, E.New("missing SSTP TLS configuration")
	}
	var err error
	options.MTU, err = tunnelMTU(options.MTU)
	if err != nil {
		return nil, err
	}
	if options.Server.Port == 0 {
		options.Server.Port = DefaultPort
	}
	if options.Host == "" {
		host := options.Server.AddrString()
		if serverName := options.TLS.ServerName(); serverName != "" {
			host = serverName
		}
		hostAddress := M.ParseSocksaddrHostPort(host, options.Server.Port).Unwrap()
		if options.Server.Port != DefaultPort {
			options.Host = hostAddress.String()
		} else if hostAddress.IsIPv6() {
			options.Host = "[" + hostAddress.AddrString() + "]"
		} else {
			options.Host = hostAddress.AddrString()
		}
	}
	if options.Logger == nil {
		options.Logger = logger.NOP()
	}
	if options.Dialer == nil {
		options.Dialer = N.SystemDialer
	}
	authentication := auth.Config{
		Username: options.Username,
		Password: options.Password,
		Identity: options.Identity,
		Methods:  options.AuthMethods,
		EAPTLS:   options.EAPTLS,
	}
	if err := authentication.Validate(); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(options.Context)
	return &Client{
		packetReader:   newPacketReader(ctx, options.IncomingPacketHeadroom),
		options:        options,
		authentication: authentication,
		cancel:         cancel,
		updated:        make(chan struct{}),
	}, nil
}

func (c *Client) Start() error {
	c.group.Go(c.loop)
	return nil
}

func (c *Client) Close() error {
	c.cancel()
	c.group.Wait()
	c.drain()
	return nil
}

func (c *Client) Suspend() {
	c.access.Lock()
	defer c.access.Unlock()
	c.suspended = true
	c.interrupt()
}

func (c *Client) Resume() {
	c.access.Lock()
	defer c.access.Unlock()
	if c.suspended {
		c.suspended = false
		c.signal()
	}
}

func (c *Client) UpdateNetwork() {
	c.access.Lock()
	defer c.access.Unlock()
	c.interrupt()
}

func (c *Client) interrupt() {
	if c.cancelAttempt != nil {
		c.cancelAttempt()
	}
}

func (c *Client) close() {
	if c.writer.Swap(nil) == nil {
		return
	}
	if c.options.OnTunnelClosed != nil {
		c.options.OnTunnelClosed()
	}
	c.access.Lock()
	c.status.Ready = false
	c.status.Configuration = TunnelConfiguration{}
	c.signal()
	c.access.Unlock()
}

func (c *Client) Status() ClientStatus {
	c.access.Lock()
	defer c.access.Unlock()
	return c.status
}

func (c *Client) StatusUpdated() <-chan struct{} {
	c.access.Lock()
	defer c.access.Unlock()
	return c.updated
}

func (c *Client) signal() {
	close(c.updated)
	c.updated = make(chan struct{})
}

func (c *Client) Ready() bool {
	return c.writer.Load() != nil
}

func (c *Client) WaitReady(ctx context.Context) error {
	for {
		c.access.Lock()
		status, updated := c.status, c.updated
		c.access.Unlock()
		if status.Ready || status.TerminalError != nil {
			return status.TerminalError
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-c.ctx.Done():
			return net.ErrClosed
		case <-updated:
		}
	}
}

func (c *Client) WaitAddress(ctx context.Context, destination netip.Addr) error {
	for {
		c.access.Lock()
		status, updated := c.status, c.updated
		c.access.Unlock()
		if !status.Ready {
			return ErrClientNotReady
		}
		config := status.Configuration
		if slices.ContainsFunc(config.Addresses, func(prefix netip.Prefix) bool { return prefix.Addr().BitLen() == destination.BitLen() }) {
			return nil
		}
		if destination.Is4() && !config.IPv4Pending {
			return E.New("missing IPv4 local address")
		}
		if destination.Is6() && !config.IPv6Pending {
			return E.New("missing IPv6 local address")
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-c.ctx.Done():
			return net.ErrClosed
		case <-updated:
		}
	}
}

func (c *Client) loop() {
	var delay time.Duration
	for c.ctx.Err() == nil {
		c.access.Lock()
		if c.suspended {
			updated := c.updated
			c.access.Unlock()
			select {
			case <-updated:
			case <-c.ctx.Done():
			}
			continue
		}
		ctx, cancel := context.WithCancel(c.ctx)
		c.cancelAttempt = cancel
		c.access.Unlock()
		if delay != 0 {
			select {
			case <-ctx.Done():
				delay = 0
				cancel()
				continue
			case <-time.After(delay):
			}
		}
		err := c.connect(ctx)
		c.access.Lock()
		c.cancelAttempt = nil
		if !c.status.EstablishedAt.IsZero() {
			delay = 0
		}
		c.status = ClientStatus{}
		switch {
		case ctx.Err() != nil:
			delay = 0
		case errors.Is(err, ErrAuthenticationFailed):
			c.status.TerminalError = err
		default:
			c.status.LastError = err
			delay = min(time.Minute, max(time.Second, 2*delay))
		}
		c.signal()
		terminal := c.status.TerminalError != nil
		c.access.Unlock()
		if ctx.Err() == nil {
			c.options.Logger.Error(E.Cause(err, "SSTP connection to ", c.options.Server))
		}
		cancel()
		if terminal {
			return
		}
	}
}

func (c *Client) connect(ctx context.Context) error {
	conn, err := c.options.Dialer.DialContext(ctx, N.NetworkTCP, c.options.Server)
	if err != nil {
		return err
	}
	defer conn.Close()
	tlsConn, err := tls.ClientHandshake(ctx, conn, c.options.TLS)
	if err != nil {
		return E.Cause(err, "TLS handshake")
	}
	tlsConn.SetDeadline(time.Now().Add(negotiationTimeout))
	stop := context.AfterFunc(ctx, func() { tlsConn.SetDeadline(time.Now()) })
	defer stop()
	stream, err := wire.ClientHandshake(tlsConn, c.options.Host)
	if err != nil {
		return err
	}
	certificate := tlsConn.ConnectionState().PeerCertificates[0]
	return runCall(ctx, stream, certificate.Raw, c.authentication, c.options.MTU, &c.packetReader, c)
}

func (c *Client) open(result *auth.Result) (ppp.NetworkOptions, error) {
	c.access.Lock()
	c.status.AuthMethod = result.Method
	c.access.Unlock()
	return ppp.NetworkOptions{IPv4: true, IPv6: true, MPPE: c.options.MPPE}, nil
}

func (c *Client) discover(mtu uint32) ip.Discovery {
	return ip.NewHost(mtu)
}

func mergeAddresses(first, second []netip.Addr) []netip.Addr {
	result := slices.Clone(first)
	for _, address := range second {
		if !slices.Contains(result, address) {
			result = append(result, address)
		}
	}
	return result
}

func (c *Client) configure(writer *packetWriter, link ppp.Configuration, config ip.Configuration) error {
	remote := M.AddrPortFromNet(writer.conn.RemoteAddr())
	configuration := TunnelConfiguration{
		MTU:           config.MTU,
		Addresses:     config.Addresses,
		Peer4:         link.Peer4,
		Peer6:         link.Peer6,
		RemoteAddress: remote.Addr().Unmap().WithZone(""),
		Routes:        config.Routes,
		SearchDomains: config.SearchDomains,
		DNS:           mergeAddresses(link.DNS, config.DNS),
		IPv4Pending:   link.IPv4Pending,
		IPv6Pending:   link.IPv6Pending || config.IPv6Pending,
		DNSPending:    link.IPv4Pending || link.IPv6Pending || config.DNSPending,
	}
	status := c.Status()
	if status.Configuration.equal(configuration) {
		return nil
	}
	if len(configuration.Addresses) == 0 {
		c.close()
		return nil
	}
	if handler := c.options.OnTunnelConfiguration; handler != nil {
		if err := handler(configuration); err != nil {
			return E.Cause(err, "configure SSTP tunnel")
		}
	}
	if !status.Ready {
		status.LastError = nil
		status.Ready = true
		status.LocalAddress = M.AddrPortFromNet(writer.conn.LocalAddr())
		status.RemoteAddress = remote
		status.EstablishedAt = time.Now()
		c.options.Logger.Info("connected to ", remote, " via SSTP, addresses ", strings.Join(common.Map(configuration.Addresses, netip.Prefix.String), " "), ", MTU ", configuration.MTU)
	}
	status.Configuration = configuration
	c.access.Lock()
	c.writer.Store(writer)
	c.status = status
	c.signal()
	c.access.Unlock()
	return nil
}

func (c *Client) WriteDataPackets(packets [][]byte) ([]RejectedPacket, error) {
	return c.WriteDataPacketBuffers(common.Map(packets, packetBuffer))
}

func (c *Client) WriteDataPacketBuffers(packets []*buf.Buffer) ([]RejectedPacket, error) {
	writer := c.writer.Load()
	if writer == nil {
		buf.ReleaseMulti(packets)
		return nil, nil
	}
	return writer.write(packets)
}
