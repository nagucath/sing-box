package tailscale

import (
	"maps"
	"net/netip"
	"slices"

	"github.com/sagernet/sing-tailscale/control"
	"github.com/sagernet/sing-tailscale/derp"
	"github.com/sagernet/sing-tailscale/internal/engine"
	"github.com/sagernet/sing-tailscale/internal/transport"
	"github.com/sagernet/sing-tailscale/key"
	"github.com/sagernet/sing/common"
	E "github.com/sagernet/sing/common/exceptions"
)

func (n *node) watch(privateKey key.NodePrivate) error {
	if n.session == nil {
		session, err := engine.New(engine.Options{
			Transport: transport.Options{
				Environment:                n.runtime.Environment,
				Context:                    n.ctx,
				PrivateKey:                 privateKey,
				DiscoKey:                   n.discoKey,
				InboundHeadroom:            n.runtime.InboundHeadroom,
				ListenPort:                 n.options.ListenPort,
				HomeDERP:                   n.options.HomeDERP,
				MTU:                        n.options.MTU,
				RelayServerPort:            n.options.RelayServerPort,
				RelayServerStaticEndpoints: n.options.RelayServerStaticEndpoints,
				AppName:                    n.options.AppName,
				OnNetworkChange: func(info transport.NetworkInfo) {
					n.control.SetNetworkInfo(info.NetInfo, info.Endpoints, info.EndpointTypes)
				},
				ControlStreaming: n.control.Streaming,
			},
			WriteInbound:     n.runtime.WriteInbound,
			NewOutboundQueue: n.runtime.NewOutboundQueue,
		})
		if err != nil {
			return E.Cause(err, "create tunnel")
		}
		session.SetPeerAPIPort(n.peerAPIPort)
		n.nodeKey = privateKey.Public()
		n.session = session
	}
	n.control.Watch()
	return nil
}

func (n *node) localizeDERP(network *control.NetworkMap) {
	if n.options.CustomDERP == nil && !n.options.DisableControlDERP {
		return
	}
	issued := network.DERPMap
	if n.localDERP != nil && issued == n.localDERP {
		return
	}
	if n.localDERP == nil || issued != n.issuedDERP {
		local := &derp.Map{Regions: make(map[int]*derp.Region)}
		if issued != nil && !n.options.DisableControlDERP {
			maps.Copy(local.Regions, issued.Regions)
			local.HomeParams = issued.HomeParams
		}
		if region := n.options.CustomDERP; region != nil {
			local.Regions[region.RegionID] = region
		}
		n.issuedDERP, n.localDERP = issued, local
	}
	network.DERPMap = n.localDERP
}

func (n *node) suspend() {
	if n.state == StateStopped {
		return
	}
	n.pending, n.retry = nil, nil
	if n.session != nil {
		n.session.Suspend()
		device := n.device
		device.suspended = true
		if err := n.configure(device); err != nil {
			n.runtime.Logger.Error(E.Cause(err, "suspend interface"))
		}
	}
	n.control.Suspend(n.manualLogin)
	if n.manualLogin {
		n.transition(StateStarting, nil)
		return
	}
	n.authURL = ""
	n.transition(StateStopped, nil)
}

func (n *node) leave() {
	n.pending, n.retry = nil, nil
	n.view = emptyView()
	n.pruneExitStacks(&n.view)
	if n.session != nil {
		if err := n.session.Close(); err != nil {
			n.runtime.Logger.Warn(E.Cause(err, "close tunnel"))
		}
		n.session = nil
		n.control.ClearNetworkInfo()
	}
	if err := n.configure(InterfaceConfig{}); err != nil {
		n.runtime.Logger.Error(E.Cause(err, "clear interface"))
	}
}

func (n *node) configure(config InterfaceConfig) error {
	if n.disableIPv6 {
		config.Addresses = common.Filter(config.Addresses, hasIPv4)
		config.Routes = common.Filter(config.Routes, hasIPv4)
	}
	if config.suspended {
		config.Routes = nil
	} else if n.options.SystemInterface {
		for _, address := range []netip.Addr{MagicDNS4, MagicDNS6} {
			if slices.ContainsFunc(config.Addresses, func(prefix netip.Prefix) bool { return prefix.Addr().Is4() == address.Is4() }) {
				config.Routes = append(slices.Clip(config.Routes), netip.PrefixFrom(address, address.BitLen()))
			}
		}
	}
	if n.device.suspended == config.suspended && slices.Equal(n.device.Addresses, config.Addresses) &&
		slices.Equal(n.device.Routes, config.Routes) {
		return nil
	}
	err := n.runtime.Configure(config)
	if err != nil {
		return err
	}
	if !slices.Equal(n.device.Addresses, config.Addresses) {
		for id, stack := range n.exitStacks {
			if err := stack.UpdateAddresses(config.Addresses); err != nil {
				return E.Cause(err, "update addresses for exit node ", id)
			}
		}
	}
	n.device = config
	var services []control.Service
	if !config.suspended {
		services = control.PeerAPIServices(config.Addresses, n.peerAPIPort, n.runtime.ExchangePeerDNS != nil)
	}
	n.services = services
	return nil
}

func (n *node) rebind() error {
	if err := n.session.Rebind(n.ctx); err != nil {
		return err
	}
	if n.updateLocalRoutes() && n.view.ExitNode != nil {
		if err := n.apply(n.view.Network, n.exit, true); err != nil {
			return err
		}
		n.runtime.Logger.Debug("updated local route exclusions for exit node")
		n.notify()
	}
	return nil
}

func (n *node) updateLocalRoutes() bool {
	if !n.options.ExitNodeAllowLANAccess {
		return false
	}
	prefixes := transport.LocalPrefixes(n.runtime.InterfaceFinder)
	if slices.Equal(prefixes, n.local) {
		return false
	}
	n.local = prefixes
	return true
}
