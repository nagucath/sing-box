package transport

import (
	"context"
	"net/netip"
	"sync"

	defaultGateway "github.com/sagernet/sing-tailscale/internal/gateway"
	"github.com/sagernet/sing-tailscale/internal/portmap"
	"github.com/sagernet/sing/common/bufio"
)

func (env Environment) mappingConfig(sockets sockets) portmap.Config {
	port := sockets[0].LocalPort()
	if port == 0 {
		env.Logger.Debug("skipping port mapping: no IPv4 listener")
		return portmap.Config{}
	}
	var gateway netip.Addr
	if env.DefaultGateway != nil {
		gateway = env.DefaultGateway()
	} else {
		gateway = defaultGateway.Default()
	}
	if !gateway.Is4() {
		env.Logger.Debug("skipping port mapping: no default IPv4 gateway")
		return portmap.Config{}
	}
	iface, err := env.InterfaceFinder.ByAddr(gateway)
	if err != nil {
		env.Logger.Debug("find interface for gateway ", gateway, ": ", err)
		return portmap.Config{}
	}
	for _, prefix := range iface.Addresses {
		if prefix.Contains(gateway) {
			return portmap.Config{
				Local:   netip.AddrPortFrom(prefix.Addr(), port),
				Gateway: gateway,
			}
		}
	}
	env.Logger.Debug("skipping port mapping: no local subnet for gateway ", gateway)
	return portmap.Config{}
}

type portMapper struct {
	config  portmap.Config
	updates chan portmap.Mapping
	cancel  context.CancelFunc
	wait    sync.WaitGroup
}

func (m *portMapper) update(ctx context.Context, env Environment, config portmap.Config) {
	if m.config == config {
		return
	}
	m.close()
	if !config.Local.IsValid() {
		return
	}
	socket, err := env.ListenPacket(ctx, "udp4", netip.AddrPortFrom(config.Local.Addr(), 0))
	if err != nil {
		env.Logger.Debug("open port mapper: ", err)
		return
	}
	m.config = config
	ctx, m.cancel = context.WithCancel(ctx)
	m.updates = make(chan portmap.Mapping, 1)
	env.Logger.Debug("requesting UDP port mapping for ", config.Local, " via ", config.Gateway, " (UPnP allowed=", !config.DisableUPnP, ")")
	m.wait.Go(func() { portmap.Run(ctx, config, bufio.NewPacketConn(socket), env.DirectDialer, env.Logger, m.updates) })
}

func (m *portMapper) close() {
	if m.cancel != nil {
		m.cancel()
		m.wait.Wait()
		*m = portMapper{}
	}
}
