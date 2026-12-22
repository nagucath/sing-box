package derp

import (
	"context"
	"crypto/tls"
	"maps"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/sagernet/sing-tailscale/key"
	"github.com/sagernet/sing/common/buf"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
	N "github.com/sagernet/sing/common/network"
)

type ClientOptions struct {
	Context       context.Context
	Logger        logger.ContextLogger
	PrivateKey    key.NodePrivate
	AppName       string
	Dialer        N.Dialer
	Lookup        func(context.Context, string) ([]netip.Addr, error)
	TLSConfig     *tls.Config
	FrontHeadroom int
	OnPacket      func(region int, source key.NodePublic, packet *buf.Buffer)
}

type Client struct {
	ctx     context.Context
	cancel  context.CancelFunc
	options ClientOptions
	wait    sync.WaitGroup
	access  sync.Mutex
	home    int
	regions map[int]*Region
	active  map[int]*regionConn
	reverse map[key.NodePublic]*regionConn
}

type regionConn struct {
	region   *Region
	cancel   context.CancelFunc
	outgoing outbox
	lastUsed time.Time
}

func NewClient(options ClientOptions) *Client {
	return &Client{
		options: options,
		active:  make(map[int]*regionConn),
		reverse: make(map[key.NodePublic]*regionConn),
	}
}

func (c *Client) Update(relays *Map, home int) {
	c.access.Lock()
	defer c.access.Unlock()
	if relays == nil {
		c.regions = nil
	} else {
		c.regions = relays.Regions
	}
	for id, current := range c.active {
		if !current.region.sameNodes(c.regions[id]) {
			c.remove(current)
		} else if home != c.home && (id == home || id == c.home) {
			current.outgoing.enqueue(preferredFrame(id == home))
		}
	}
	if home != c.home {
		c.home = home
		if region := c.regions[home]; region != nil {
			c.options.Logger.Debug("preferred DERP region: ", region.RegionID, " (", region.RegionCode, ")")
		} else {
			c.options.Logger.Debug("no preferred DERP region")
		}
	}
	if c.ctx != nil && c.ctx.Err() == nil {
		c.open(home)
	}
}

func (c *Client) Send(region int, peer key.NodePublic, packet []byte) error {
	if len(packet) > maxPacketSize {
		return E.New("oversized DERP packet")
	}
	buffer := buf.NewSize(PacketHeadroom + len(packet))
	buffer.Resize(PacketHeadroom, 0)
	buffer.Write(packet)
	_, _, err := c.WritePackets(region, peer, []*buf.Buffer{buffer})
	return err
}

func (c *Client) FrontHeadroom() int {
	return PacketHeadroom
}

func (c *Client) Reply(region int, peer key.NodePublic, packet *buf.Buffer) error {
	c.access.Lock()
	defer c.access.Unlock()
	relay := c.active[region]
	if relay == nil || c.ctx.Err() != nil {
		packet.Release()
		return net.ErrClosed
	}
	return relay.writePackets(peer, []*buf.Buffer{packet})
}

func (c *Client) Routable(region int, peer key.NodePublic) bool {
	c.access.Lock()
	defer c.access.Unlock()
	return c.regions[region] != nil || c.reverse[peer] != nil
}

func (c *Client) WritePackets(region int, peer key.NodePublic, packets []*buf.Buffer) (regionID int, reverse bool, err error) {
	c.access.Lock()
	defer c.access.Unlock()
	if c.ctx == nil || c.ctx.Err() != nil {
		buf.ReleaseMulti(packets)
		return 0, false, net.ErrClosed
	}
	relay, reverse := c.reverse[peer]
	if !reverse {
		relay = c.open(region)
	}
	if relay == nil {
		buf.ReleaseMulti(packets)
		return 0, false, E.New("unknown DERP region: ", region)
	}
	return relay.region.RegionID, reverse, relay.writePackets(peer, packets)
}

func (r *regionConn) writePackets(peer key.NodePublic, packets []*buf.Buffer) error {
	r.lastUsed = time.Now()
	for i, packet := range packets {
		if packet.Len() > maxPacketSize {
			buf.ReleaseMulti(packets[i:])
			return E.New("oversized DERP packet")
		}
		prependPacket(packet, sendPacket, peer)
		if !r.outgoing.write(packet) {
			buf.ReleaseMulti(packets[i+1:])
			return E.New("DERP send queue full")
		}
	}
	return nil
}

func (c *Client) CheckConnections() {
	c.access.Lock()
	defer c.access.Unlock()
	for _, relay := range c.active {
		relay.outgoing.enqueue(pingFrame())
	}
}

func (c *Client) Suspend() {
	c.access.Lock()
	c.cancel()
	c.ctx, c.cancel = nil, nil
	for _, relay := range c.active {
		relay.outgoing.drain()
	}
	clear(c.active)
	clear(c.reverse)
	c.access.Unlock()
	c.wait.Wait()
}

func (c *Client) Resume() {
	c.access.Lock()
	defer c.access.Unlock()
	ctx, cancel := context.WithCancel(c.options.Context)
	c.ctx, c.cancel = ctx, cancel
	c.wait.Go(func() { c.maintain(ctx) })
	c.open(c.home)
}

func (c *Client) maintain(ctx context.Context) {
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			c.access.Lock()
			for id, relay := range c.active {
				if id != c.home && now.Sub(relay.lastUsed) >= 2*time.Minute {
					c.remove(relay)
				}
			}
			c.access.Unlock()
		}
	}
}

func (c *Client) remove(relay *regionConn) {
	relay.cancel()
	relay.outgoing.drain()
	delete(c.active, relay.region.RegionID)
	c.forgetRoutes(relay)
}

func (c *Client) forgetRoutes(relay *regionConn) {
	maps.DeleteFunc(c.reverse, func(_ key.NodePublic, current *regionConn) bool {
		return current == relay
	})
}

func preferredFrame(preferred bool) frame {
	f := newFrame(notePreferred, 1)
	if preferred {
		f.payload()[0] = 1
	}
	return f
}

func (c *Client) open(id int) *regionConn {
	if current := c.active[id]; current != nil {
		return current
	}
	region := c.regions[id]
	if region == nil {
		return nil
	}
	ctx, cancel := context.WithCancel(c.ctx)
	relay := &regionConn{
		region:   region,
		cancel:   cancel,
		outgoing: make(outbox, queueCapacity),
		lastUsed: time.Now(),
	}
	c.active[id] = relay
	c.wait.Go(func() {
		reconnect(ctx, c.options.Logger, region.RegionCode, func() error {
			return c.serveRegion(ctx, relay)
		})
	})
	return relay
}

func (c *Client) serveRegion(ctx context.Context, relay *regionConn) error {
	conn, err := c.connect(ctx, relay.region)
	if err != nil {
		return err
	}
	conn.headroom = max(0, c.options.FrontHeadroom-PacketHeadroom)
	c.access.Lock()
	home := c.active[c.home] == relay
	c.access.Unlock()
	if home {
		err = conn.write(preferredFrame(true))
		if err != nil {
			conn.Close()
			return err
		}
	}
	c.options.Logger.DebugContext(ctx, "connected to DERP ", relay.region.RegionID, " (", relay.region.RegionCode, ")")
	err = runSession(ctx, conn, relay.outgoing, func(packet *buf.Buffer) error {
		c.receive(relay, packet)
		return nil
	})
	c.access.Lock()
	c.forgetRoutes(relay)
	c.access.Unlock()
	return err
}

func (c *Client) receive(relay *regionConn, packet *buf.Buffer) {
	f := frame(packet.Bytes())
	if f[0] != recvPacket && f[0] != peerGone {
		packet.Release()
		return
	}
	peer := key.NodePublic(f.payload())
	id := relay.region.RegionID
	c.access.Lock()
	if f[0] == peerGone {
		if c.reverse[peer] == relay {
			delete(c.reverse, peer)
		}
		c.access.Unlock()
		packet.Release()
		return
	}
	if c.active[id] != relay {
		c.access.Unlock()
		packet.Release()
		return
	}
	relay.lastUsed = time.Now()
	c.reverse[peer] = relay
	c.access.Unlock()
	packet.Advance(PacketHeadroom)
	c.options.OnPacket(id, peer, packet)
}
