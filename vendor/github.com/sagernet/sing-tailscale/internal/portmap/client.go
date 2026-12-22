package portmap

import (
	"bytes"
	"context"
	"crypto/rand"
	random "math/rand/v2"
	"net/netip"
	"sync"
	"time"

	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

type Protocol uint8

const (
	PCP Protocol = iota + 1
	PMP
	UPnP
)

const requestedLifetime = 7200

func (p Protocol) String() string {
	switch p {
	case PCP:
		return "PCP"
	case PMP:
		return "NAT-PMP"
	case UPnP:
		return "UPnP"
	default:
		return "unknown"
	}
}

type Mapping struct {
	Address  netip.AddrPort
	Protocol Protocol
}

type Config struct {
	Local       netip.AddrPort
	Gateway     netip.Addr
	DisableUPnP bool
}

type client struct {
	local     netip.AddrPort
	gateway   M.Socksaddr
	socket    N.PacketConn
	dialer    N.Dialer
	logger    logger.Logger
	nonce     [12]byte
	responses chan []byte
	ssdp      chan []byte
	service   wanConnection
}

func Run(ctx context.Context, config Config, socket N.PacketConn, dialer N.Dialer, log logger.Logger, updates chan<- Mapping) {
	c := &client{
		local:     config.Local,
		gateway:   M.Socksaddr{Addr: config.Gateway, Port: 5351},
		socket:    socket,
		dialer:    dialer,
		logger:    log,
		responses: make(chan []byte, 1),
	}
	if !config.DisableUPnP {
		c.ssdp = make(chan []byte, 1)
	}
	rand.Read(c.nonce[:])
	var wait sync.WaitGroup
	wait.Go(c.read)
	c.run(ctx, updates)
	socket.Close()
	wait.Wait()
}

func (c *client) read() {
	buffer := buf.NewSize(4096)
	defer buffer.Release()
	for {
		buffer.Reset()
		source, err := c.socket.ReadPacket(buffer)
		if err != nil {
			return
		}
		if source.Addr.Unmap() != c.gateway.Addr || buffer.Len() < 8 {
			continue
		}
		packet := buffer.Bytes()
		var responses chan []byte
		switch {
		case source.Port == c.gateway.Port && (packet[0] == 0 || packet[0] == 2):
			responses = c.responses
		case bytes.HasPrefix(packet, []byte("HTTP/")):
			responses = c.ssdp
		default:
			continue
		}
		select {
		case responses <- bytes.Clone(packet):
		default:
		}
	}
}

func (c *client) run(ctx context.Context, updates chan<- Mapping) {
	var current Mapping
	var expires time.Time
	defer func() {
		if current.Address.IsValid() {
			c.logger.Trace("releasing ", current.Protocol, " mapping ", current.Address)
		}
		switch current.Protocol {
		case UPnP:
			releaseCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Second)
			defer cancel()
			c.service.DeletePortMappingCtx(releaseCtx, "", current.Address.Port(), "UDP")
		case PCP, PMP:
			c.socket.WritePacket(buf.As(c.request(current, 0)), c.gateway)
		}
	}()
	for ctx.Err() == nil {
		next, lifetime := c.renew(ctx, current)
		var delay time.Duration
		switch {
		case lifetime > 0:
			expires = time.Now().Add(lifetime)
			delay = lifetime/2 + random.N(lifetime/8)
			c.logger.Trace(next.Protocol, " mapping lifetime ", lifetime, ", renewing in ", delay.Round(time.Second))
		case time.Now().Before(expires):
			next = current
			delay = min(time.Minute, time.Until(expires))
			if ctx.Err() == nil {
				c.logger.Trace("renewal failed for ", current.Protocol, " mapping ", current.Address, ", retrying in ", delay.Round(time.Second))
			}
		default:
			c.service = nil
			delay = time.Minute
		}
		if current != next {
			if next.Address.IsValid() {
				c.logger.Debug(next.Protocol, " mapped UDP ", c.local, " to ", next.Address)
			} else {
				c.logger.Debug(current.Protocol, " mapping expired: ", current.Address)
			}
			current = next
			select {
			case updates <- current:
			case <-ctx.Done():
				return
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(delay):
		}
	}
}

func (c *client) renew(ctx context.Context, current Mapping) (Mapping, time.Duration) {
	switch current.Protocol {
	case UPnP:
		return c.renewUPnP(ctx, current.Address.Port())
	case PMP:
		return c.renewPMP(ctx, current.Address)
	}
	next, lifetime := c.renewPCP(ctx, current.Address)
	if lifetime == 0 && current.Protocol == 0 && c.ssdp != nil && ctx.Err() == nil {
		c.logger.Trace("no PCP or NAT-PMP mapping, trying UPnP")
		return c.renewUPnP(ctx, c.local.Port())
	}
	return next, lifetime
}
