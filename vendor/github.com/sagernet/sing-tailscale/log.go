package tailscale

import (
	"cmp"
	"slices"
	"strings"

	"github.com/sagernet/sing-tailscale/control"
	F "github.com/sagernet/sing/common/format"
	"github.com/sagernet/sing/common/logger"
)

func peerName(peer *control.Node) string {
	return cmp.Or(strings.TrimSuffix(peer.Name, "."), peer.Hostinfo.Hostname, peer.StableID)
}

func (n *node) logNetwork(config *configuration, exit string) {
	log := n.runtime.Logger
	previous, next := &n.view, &config.view
	if previous.Network == nil {
		log.Info("joined tailnet ", next.Network.Domain, " with addresses ",
			strings.Join(F.MapToString(next.Network.Self.Addresses), ", "), " and ", len(next.peersByID), " peers")
	} else {
		if !slices.Equal(previous.Network.Self.Addresses, next.Network.Self.Addresses) {
			log.Info("updated node addresses: ", strings.Join(F.MapToString(next.Network.Self.Addresses), ", "))
		}
		config.logPeers(log, previous)
	}
	switch {
	case exit == "" && n.exit != "":
		log.Info("cleared exit node")
	case next.exitProblem != "" && (next.exitProblem != previous.exitProblem || exit != n.exit):
		log.Error("exit node unavailable: ", exit, ": ", next.exitProblem)
	case next.ExitNode != nil && previous.exitID() != next.exitID():
		log.Info("using exit node ", peerName(next.ExitNode))
	}
	if previous.Network == nil || len(config.routeChanges) != 0 {
		log.Debug("selected ", len(config.device.Routes), " peer routes")
	}
	for _, prefix := range config.routeChanges {
		old, _ := previous.routes.Get(prefix)
		peer, _ := next.routes.Get(prefix)
		switch {
		case peer == nil:
			log.Trace("removed route ", prefix, " via ", peerName(old))
		case old == nil:
			log.Trace("added route ", prefix, " via ", peerName(peer))
		default:
			reason := "preferred subnet router"
			switch {
			case prefix.Bits() == 0:
				reason = "exit node"
			case isNodeAddress(peer, prefix):
				reason = "node address"
			case slices.Contains(peer.PrimaryRoutes, prefix):
				reason = "primary subnet router"
			}
			log.Debug("route ", prefix, " changed from ", peerName(old), " to ", peerName(peer), " (", reason, ")")
		}
	}
	if previous.DNS != next.DNS {
		next.DNS.logChanges(log, previous.DNS)
	}
}

func (c *configuration) logPeers(log logger.Logger, previous *networkView) {
	removed := len(previous.peersByID) + len(c.addedPeers) - len(c.view.peersByID)
	if len(c.addedPeers) != 0 || removed != 0 {
		log.Debug("updated peers: ", len(c.addedPeers), " added, ", removed, " removed, ", len(c.view.peersByID), " total")
	}
	for _, peer := range c.addedPeers {
		log.Trace("added peer ", peerName(peer), " with addresses ", strings.Join(F.MapToString(peer.Addresses), ", "))
	}
	if removed > 0 {
		for id, peer := range previous.peersByID {
			if c.view.peersByID[id] == nil {
				log.Trace("removed peer ", peerName(peer))
			}
		}
	}
	for _, peer := range c.onlineChanges {
		if *peer.Online {
			log.Trace("peer ", peerName(peer), " is online")
		} else {
			log.Trace("peer ", peerName(peer), " is offline")
		}
	}
}

func (d *DNS) logChanges(log logger.Logger, previous *DNS) {
	changed := d.magic != previous.magic || d.Suffix != previous.Suffix
	if !slices.Equal(d.SearchDomains, previous.SearchDomains) {
		log.Trace("DNS search domains: [", strings.Join(d.SearchDomains, ", "), "]")
		changed = true
	}
	if !slices.Equal(d.DefaultResolvers, previous.DefaultResolvers) {
		log.Trace("default DNS resolvers: [", strings.Join(F.MapToString(d.DefaultResolvers), ", "), "]")
		changed = true
	}
	for domain, resolvers := range d.Routes {
		if old, exists := previous.Routes[domain]; exists && slices.Equal(resolvers, old) {
			continue
		}
		if len(resolvers) == 0 {
			log.Trace("resolve ", domain, " locally")
		} else {
			log.Trace("DNS route ", domain, " via ", strings.Join(F.MapToString(resolvers), ", "))
		}
		changed = true
	}
	for domain := range previous.Routes {
		if _, exists := d.Routes[domain]; !exists {
			log.Trace("removed DNS route ", domain)
			changed = true
		}
	}
	if changed {
		log.Debug("updated DNS: MagicDNS=", d.magic, ", ", len(d.SearchDomains), " search domains, ", len(d.DefaultResolvers), " default resolvers, ", len(d.Routes), " routes")
	}
}
