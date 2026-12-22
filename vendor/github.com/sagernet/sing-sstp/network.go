package sstp

import (
	"context"
	"net/netip"
	"time"

	"github.com/sagernet/sing-sstp/internal/ppp"
	"github.com/sagernet/sing-tun/gtcpip/header"
	"github.com/sagernet/sing/common/buf"
)

func (c *call) receive(ctx context.Context, packet *buf.Buffer) error {
	protocol, payload, err := c.link.Decode(packet.Bytes())
	if err != nil || payload == nil {
		packet.Release()
		return err
	}
	if protocol != ppp.IPv4 && protocol != ppp.IPv6 {
		defer packet.Release()
		err = c.link.Handle(protocol, payload)
		if err != nil {
			return err
		}
		return c.updateNetwork()
	}
	if c.discovery == nil || protocol == ppp.IPv4 && !c.configuration.Local4.IsValid() || protocol == ppp.IPv6 && !c.configuration.Local6.IsValid() {
		packet.Release()
		return nil
	}
	source, _ := header.IPAddresses(payload)
	if !source.IsValid() || source.Is4() != (protocol == ppp.IPv4) {
		packet.Release()
		return nil
	}
	reply, handled := c.discovery.Handle(payload, time.Now())
	if handled {
		packet.Release()
		if reply != nil {
			_, err = c.writer.write([]*buf.Buffer{packetBuffer(reply)})
			if err != nil {
				return err
			}
		}
		return c.network.configure(&c.writer, c.configuration, c.discovery.Configuration())
	}
	if !c.network.acceptSource(source) {
		packet.Release()
		return nil
	}
	packet.Advance(packet.Len() - len(payload))
	select {
	case c.reader.packets <- packet:
		return nil
	case <-ctx.Done():
		packet.Release()
		return ctx.Err()
	}
}

func (c *call) updateNetwork() error {
	if !c.authenticated {
		result := c.link.Authenticated()
		if result == nil {
			return nil
		}
		c.authenticated = true
		if !c.server {
			err := c.conn.SendConnected(c.certificate, result.HLAK[:])
			if err != nil {
				return err
			}
			c.connected = true
			c.resetEcho()
		}
		options, err := c.network.open(result)
		if err != nil {
			return err
		}
		err = c.link.StartNetwork(options)
		if err != nil {
			return err
		}
	}
	if !c.connected {
		return nil
	}
	config := c.link.Configuration()
	c.writer.configure(c.link, config)
	if c.discovery == nil && !config.Local4.IsValid() && !config.Local6.IsValid() {
		return nil
	}
	if c.discovery == nil || config.MTU != c.configuration.MTU {
		c.discovery = c.network.discover(config.MTU)
	}
	c.configuration = config
	c.discovery.Update(config.Local4, config.Peer4, config.Local6, config.Peer6, time.Now())
	return c.network.configure(&c.writer, config, c.discovery.Configuration())
}

func (c *Client) acceptSource(source netip.Addr) bool {
	return true
}
