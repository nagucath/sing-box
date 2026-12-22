package tailscale

import (
	"net/netip"
	"strings"

	"github.com/sagernet/sing-tailscale/control"
	"github.com/sagernet/sing-tailscale/internal/engine"
	"github.com/sagernet/sing-tailscale/internal/peer"
	"github.com/sagernet/sing-tailscale/internal/policy"
	"github.com/sagernet/sing-tailscale/internal/transport"
	"github.com/sagernet/sing-tailscale/key"
	E "github.com/sagernet/sing/common/exceptions"

	"github.com/gaissmai/bart"
)

type preferences struct {
	acceptRoutes  bool
	advertiseExit bool
	exit          string
	advertised    []netip.Prefix
	local         []netip.Prefix
	client        *Client
}

type configuration struct {
	view          networkView
	device        InterfaceConfig
	session       engine.Config
	addedPeers    []*control.Node
	onlineChanges []*control.Node
	routeChanges  []netip.Prefix
}

func compile(network *control.NetworkMap, prefs preferences, previous *networkView) (*configuration, error) {
	next := new(configuration)
	next.view = networkView{
		Network:   network,
		peersByIP: make(map[netip.Addr]*control.Node),
		peersByID: make(map[string]*control.Node, len(network.Peers)),
		nodeKeys:  make(map[key.NodePublic]bool, len(network.Peers)+1),
		routes:    new(bart.Table[*control.Node]),
	}
	view := &next.view
	view.nodeKeys[network.Self.Key] = true
	for peer := range view.activePeers {
		for _, address := range peer.Addresses {
			view.peersByIP[address.Addr()] = peer
		}
		view.peersByID[peer.StableID] = peer
		if previous.Network != nil {
			old := previous.peersByID[peer.StableID]
			if old == nil {
				next.addedPeers = append(next.addedPeers, peer)
			} else if peer.Online != nil && (old.Online == nil || *old.Online != *peer.Online) {
				next.onlineChanges = append(next.onlineChanges, peer)
			}
		}
		view.nodeKeys[peer.Key] = true
	}
	if prefs.exit != "" {
		view.ExitNode, view.exitProblem = view.findExit(prefs.exit)
	}
	peers := view.peersByIP
	access, err := policy.New(network.PacketFilter, func(ip netip.Addr, capability string) bool {
		node := peers[ip]
		return node != nil && node.HasCap(capability)
	})
	if err != nil {
		return nil, E.Cause(err, "compile packet filter")
	}
	view.policy = access
	view.advertisesExit = prefs.advertiseExit
	view.selectRoutes(prefs.acceptRoutes)
	if view.ExitNode != nil {
		view.excluded, err = view.exitExclusions(prefs.local)
		if err != nil {
			return nil, err
		}
	}
	view.DNS = newDNS(network, view, previous, prefs.client)
	session := engine.Config{
		Addresses:       network.Self.Addresses,
		AdvertiseRoutes: prefs.advertised,
		Policy:          access,
		Transport: transport.Config{
			DERPMap:             network.DERPMap,
			RelayClientDisabled: network.Self.HasCap("disable-relay-client"),
			RelayServerDisabled: network.Self.HasCap("disable-relay-server"),
			UPnPDisabled:        network.Self.HasCap("debug-disable-upnp"),
			Peers:               make([]peer.Config, 0, len(network.Peers)),
		},
	}
	for node := range view.activePeers {
		config, err := view.configurePeer(node)
		if err != nil {
			return nil, err
		}
		session.Transport.Peers = append(session.Transport.Peers, config)
	}
	next.session = session
	next.configureInterface(previous)
	return next, nil
}

func (s *networkView) activePeers(yield func(*control.Node) bool) {
	for _, peer := range s.Network.Peers {
		if !peer.Expired && !yield(peer) {
			return
		}
	}
}

func (s *networkView) findExit(name string) (*control.Node, string) {
	match := s.peersByID[name]
	if match == nil {
		if address, err := netip.ParseAddr(name); err == nil {
			match = s.peersByIP[address.Unmap()]
		} else {
			name = strings.TrimSuffix(name, ".")
			for peer := range s.activePeers {
				dnsName := strings.TrimSuffix(peer.Name, ".")
				label, _, _ := strings.Cut(dnsName, ".")
				if !strings.EqualFold(dnsName, name) && !strings.EqualFold(label, name) && !strings.EqualFold(peer.Hostinfo.Hostname, name) {
					continue
				}
				if match != nil {
					return nil, "multiple peers match this name"
				}
				match = peer
			}
		}
	}
	if match == nil {
		return nil, "peer not found"
	}
	if !match.ExitNodeOption() {
		return nil, "peer does not advertise a default route"
	}
	return match, ""
}
