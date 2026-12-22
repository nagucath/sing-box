package tailcat

import (
	"bytes"
	"context"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/sagernet/sing-tailscale/internal/engine"
	"github.com/sagernet/sing-tailscale/internal/peer"
	"github.com/sagernet/sing-tailscale/internal/policy"
	"github.com/sagernet/sing-tailscale/internal/transport"
	"github.com/sagernet/sing-tailscale/key"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

var _ N.Dialer = (*Client)(nil)

type ClientOptions struct {
	Context         context.Context
	Environment     Environment
	NewStack        func(StackOptions) (Stack, error)
	PrivateKey      key.NodePrivate
	PresharedKey    [32]byte
	DERP            DERPOptions
	ServerPublicKey key.NodePublic
	ServerDiscoKey  key.DiscoPublic
	KeepSession     func(context.Context) bool
}

type Client struct {
	endpoint
	cancel      context.CancelFunc
	server      key.NodePublic
	serverDisco key.DiscoPublic
	keepSession func(context.Context) bool
	access      sync.Mutex
	session     *session
	opening     *opening
	wake        chan struct{}
	active      int
	idle        bool
}

type opening struct {
	done chan struct{}
	err  error
}

func NewClient(options ClientOptions) (*Client, error) {
	if options.ServerPublicKey.IsZero() {
		return nil, E.New("missing server public key")
	}
	if options.PrivateKey.IsZero() {
		options.PrivateKey = key.NewNode()
	}
	ctx, cancel := context.WithCancel(options.Context)
	e, err := newEndpoint(ctx, options.Environment, options.NewStack, options.PrivateKey, options.PresharedKey, options.DERP, "client")
	if err != nil {
		cancel()
		return nil, err
	}
	return &Client{
		endpoint:    e,
		cancel:      cancel,
		server:      options.ServerPublicKey,
		serverDisco: options.ServerDiscoKey,
		keepSession: options.KeepSession,
	}, nil
}

func (c *Client) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	s, err := c.acquire(ctx)
	if err != nil {
		return nil, err
	}
	conn, err := s.stack.DialContext(ctx, network, M.SocksaddrFrom(mapNAT64(destination.Addr), destination.Port))
	if err != nil {
		c.release(false)
		return nil, err
	}
	var remote net.Addr = destination.TCPAddr()
	if N.NetworkName(network) == N.NetworkUDP {
		remote = destination.UDPAddr()
	}
	return &clientConn{Conn: conn, remote: remote, release: c.releaseFunc(ctx)}, nil
}

func (c *Client) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	s, err := c.acquire(ctx)
	if err != nil {
		return nil, err
	}
	conn, err := s.stack.ListenPacket(ctx, M.SocksaddrFrom(mapNAT64(destination.Addr), destination.Port))
	if err != nil {
		c.release(false)
		return nil, err
	}
	return &clientPacketConn{NetPacketConn: bufio.NewPacketConn(conn), release: c.releaseFunc(ctx)}, nil
}

func (c *Client) SetKeepIdleConnections(keep bool) {
	c.access.Lock()
	defer c.access.Unlock()
	c.idle = !keep
	if c.idle && c.active == 0 {
		c.closeSessionLocked()
	}
}

func (c *Client) CloseIdleConnections() {
	c.access.Lock()
	defer c.access.Unlock()
	if c.active == 0 {
		c.closeSessionLocked()
	}
}

func (c *Client) SetSuspended(suspended bool) {
	c.access.Lock()
	defer c.access.Unlock()
	if (c.wake != nil) == suspended {
		return
	}
	if suspended {
		c.wake = make(chan struct{})
	} else {
		close(c.wake)
		c.wake = nil
	}
	if c.session != nil {
		c.session.setSuspended(suspended)
	}
}

func (c *Client) Close() error {
	c.cancel()
	c.access.Lock()
	if pending := c.opening; pending != nil {
		c.access.Unlock()
		<-pending.done
		c.access.Lock()
	}
	defer c.access.Unlock()
	return c.closeSessionLocked()
}

func (c *Client) acquire(ctx context.Context) (*session, error) {
	for {
		c.access.Lock()
		if c.ctx.Err() != nil {
			c.access.Unlock()
			return nil, net.ErrClosed
		}
		if wake := c.wake; wake != nil {
			c.access.Unlock()
			select {
			case <-wake:
				continue
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-c.ctx.Done():
				return nil, net.ErrClosed
			}
		}
		if s := c.session; s != nil {
			c.active++
			c.access.Unlock()
			s.signal()
			return s, nil
		}
		if pending := c.opening; pending != nil {
			c.access.Unlock()
			select {
			case <-pending.done:
				if pending.err != nil {
					return nil, pending.err
				}
				continue
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
		pending := &opening{done: make(chan struct{})}
		c.opening = pending
		c.access.Unlock()

		s, err := c.connect(ctx)
		c.access.Lock()
		if err == nil {
			c.environment.Logger.Info("connected to Tailcat server")
			c.session = s
			if c.wake != nil {
				s.setSuspended(true)
			}
		} else if ctx.Err() == nil {
			pending.err = err
		}
		c.opening = nil
		close(pending.done)
		c.access.Unlock()
		if err != nil {
			return nil, err
		}
	}
}

func (c *Client) connect(ctx context.Context) (*session, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(c.ctx, cancel)
	defer stop()
	discoKey := key.NewDisco()
	localNode := c.privateKey.Public()
	localDisco := discoKey.Public()
	handler := &clientRegistration{
		server:    c.server,
		region:    c.derp.regionID,
		request:   append(append([]byte(meowPing), localNode[:]...), localDisco[:]...),
		responses: make(chan [16]byte, 1),
		ready:     make(chan struct{}),
	}
	s, err := newSession(ctx, &c.endpoint, "tailcat-client", discoKey, engine.Config{
		Addresses: []netip.Prefix{netip.PrefixFrom(c.address, 128)},
		Policy:    new(policy.Policy),
		Transport: transport.Config{Peers: []peer.Config{{
			Key:          c.server,
			DiscoKey:     c.serverDisco,
			HomeDERP:     c.derp.regionID,
			Addresses:    []netip.Prefix{prefix(c.server)},
			AllowedIPs:   []netip.Prefix{allIPv6},
			PresharedKey: c.presharedKey,
		}}},
	}, handler)
	if err != nil {
		return nil, E.Cause(err, "connect to Tailcat server")
	}
	ctx, cancelWait := context.WithTimeout(ctx, 10*time.Second)
	defer cancelWait()
	select {
	case <-handler.ready:
		return s, nil
	case <-ctx.Done():
		return nil, E.Errors(E.Cause(ctx.Err(), "register with Tailcat server"), s.close())
	}
}

func (c *Client) releaseFunc(ctx context.Context) func() {
	keep := c.keepSession != nil && c.keepSession(ctx)
	return sync.OnceFunc(func() { c.release(keep) })
}

func (c *Client) release(keepSession bool) {
	c.access.Lock()
	defer c.access.Unlock()
	c.active--
	if c.idle && !keepSession && c.active == 0 {
		c.closeSessionLocked()
	}
}

func (c *Client) closeSessionLocked() error {
	s := c.session
	if s == nil {
		return nil
	}
	c.session = nil
	c.environment.Logger.Info("disconnected from Tailcat server")
	return s.close()
}

type clientRegistration struct {
	server    key.NodePublic
	region    int
	request   []byte
	responses chan [16]byte
	ready     chan struct{}
}

func (r *clientRegistration) receive(source key.NodePublic, packet []byte) bool {
	if !bytes.HasPrefix(packet, []byte(meowPrefix)) {
		return false
	}
	payload, found := bytes.CutPrefix(packet, []byte(meowPong))
	if !found || source != r.server {
		return true
	}
	var id [16]byte
	copy(id[:], payload)
	select {
	case r.responses <- id:
	default:
	}
	return true
}

func (r *clientRegistration) run(s *session) {
	const retryInterval = time.Second
	const refreshInterval = 30 * time.Second
	timer := time.NewTimer(0)
	defer timer.Stop()
	var registered bool
	var previous [16]byte
	var lastSent time.Time
	for {
		select {
		case <-s.ctx.Done():
			return
		case id := <-r.responses:
			if registered && previous != id {
				s.engine.RestartPeer(r.server)
				s.logger.Info("Tailcat server restarted")
			}
			s.engine.Discover(r.server)
			if !registered {
				close(r.ready)
				registered = true
			}
			previous = id
			timer.Reset(refreshInterval)
		case <-s.refresh:
			if s.suspended.Load() {
				timer.Stop()
			} else {
				timer.Reset(max(0, retryInterval-time.Since(lastSent)))
			}
		case <-timer.C:
			if s.suspended.Load() {
				continue
			}
			err := s.engine.SendDERP(r.region, r.server, r.request)
			if err != nil {
				s.logger.Debug(E.Cause(err, "register with Tailcat server"))
			}
			lastSent = time.Now()
			timer.Reset(retryInterval)
		}
	}
}

type clientConn struct {
	net.Conn
	remote  net.Addr
	release func()
}

func (c *clientConn) RemoteAddr() net.Addr {
	return c.remote
}

func (c *clientConn) Close() error {
	err := c.Conn.Close()
	c.release()
	return err
}

func (c *clientConn) ReaderReplaceable() bool { return true }
func (c *clientConn) WriterReplaceable() bool { return true }
func (c *clientConn) Upstream() any           { return c.Conn }

type clientPacketConn struct {
	N.NetPacketConn
	release func()
}

func (c *clientPacketConn) ReadFrom(buffer []byte) (int, net.Addr, error) {
	n, source, err := c.NetPacketConn.ReadFrom(buffer)
	if err != nil {
		return n, nil, err
	}
	address := M.SocksaddrFromNet(source)
	address.Addr = unmapNAT64(address.Addr)
	return n, address.UDPAddr(), nil
}

func (c *clientPacketConn) WriteTo(buffer []byte, addr net.Addr) (int, error) {
	destination := M.SocksaddrFromNet(addr)
	destination.Addr = mapNAT64(destination.Addr)
	return c.NetPacketConn.WriteTo(buffer, destination.UDPAddr())
}

func (c *clientPacketConn) ReadPacket(buffer *buf.Buffer) (M.Socksaddr, error) {
	source, err := c.NetPacketConn.ReadPacket(buffer)
	if err != nil {
		return M.Socksaddr{}, err
	}
	source.Addr = unmapNAT64(source.Addr)
	return source, nil
}

func (c *clientPacketConn) WritePacket(buffer *buf.Buffer, destination M.Socksaddr) error {
	destination.Addr = mapNAT64(destination.Addr)
	return c.NetPacketConn.WritePacket(buffer, destination)
}

func (c *clientPacketConn) Close() error {
	err := c.NetPacketConn.Close()
	c.release()
	return err
}

func (c *clientPacketConn) Upstream() any {
	return c.NetPacketConn
}
