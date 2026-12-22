package ppp

import (
	"net/netip"
	"slices"

	E "github.com/sagernet/sing/common/exceptions"
)

const (
	optionIPAddresses   = 1
	optionIPAddress     = 3
	optionPrimaryDNS    = 129
	optionPrimaryWINS   = 130
	optionSecondaryDNS  = 131
	optionSecondaryWINS = 132
)

type ipcpOptions struct {
	server        bool
	local         netip.Addr
	peer          netip.Addr
	addressOption byte
	servers       [4]netip.Addr
	suggested     bool
}

func (o *ipcpOptions) init(config NetworkOptions, server bool) {
	*o = ipcpOptions{
		server:        server,
		local:         config.Local4,
		peer:          config.Peer4,
		addressOption: optionIPAddress,
	}
	if server {
		o.setServers(optionPrimaryDNS, config.DNS)
		o.setServers(optionPrimaryWINS, config.WINS)
	} else {
		if !o.local.Is4() {
			o.local = netip.IPv4Unspecified()
		}
		o.servers[0] = netip.IPv4Unspecified()
		o.servers[optionSecondaryDNS-optionPrimaryDNS] = netip.IPv4Unspecified()
	}
}

func (o *ipcpOptions) setServers(first byte, list []netip.Addr) {
	index := int(first - optionPrimaryDNS)
	for _, address := range list {
		if address.Is4() && !address.IsUnspecified() {
			o.servers[index] = address
			index += 2
			if index >= len(o.servers) {
				break
			}
		}
	}
}

func (o *ipcpOptions) request() []byte {
	var data []byte
	switch o.addressOption {
	case optionIPAddress:
		data = appendOption(data, optionIPAddress, o.local.AsSlice())
	case optionIPAddresses:
		peer := o.peer
		if !peer.Is4() {
			peer = netip.IPv4Unspecified()
		}
		data = appendOption(data, optionIPAddresses, append(o.local.AsSlice(), peer.AsSlice()...))
	}
	if !o.server {
		for i, address := range o.servers {
			if address.IsValid() {
				data = appendOption(data, optionPrimaryDNS+byte(i), address.AsSlice())
			}
		}
	}
	return data
}

func (o *ipcpOptions) check(options []option) (byte, []byte, error) {
	var reply response
	var peer netip.Addr
	local := o.local
	for _, opt := range options {
		switch {
		case opt.kind == optionIPAddress && len(opt.value) == 4:
			peer = netip.AddrFrom4([4]byte(opt.value))
			if o.server && peer != o.peer {
				reply.nak = appendOption(reply.nak, opt.kind, o.peer.AsSlice())
			} else if peer.IsUnspecified() {
				if o.peer.Is4() && !o.peer.IsUnspecified() {
					reply.nak = appendOption(reply.nak, opt.kind, o.peer.AsSlice())
				} else {
					reply.reject = append(reply.reject, opt.raw...)
				}
			}
		case opt.kind == optionIPAddresses && len(opt.value) == 8:
			peer = netip.AddrFrom4([4]byte(opt.value))
			target := netip.AddrFrom4([4]byte(opt.value[4:]))
			if o.server {
				if peer != o.peer || target != local {
					reply.nak = appendOption(reply.nak, opt.kind, append(o.peer.AsSlice(), local.AsSlice()...))
				}
			} else if peer.IsUnspecified() || target.IsUnspecified() {
				reply.reject = append(reply.reject, opt.raw...)
			} else {
				local = target
			}
		case o.server && opt.kind >= optionPrimaryDNS && opt.kind <= optionSecondaryWINS && len(opt.value) == 4:
			address := o.servers[opt.kind-optionPrimaryDNS]
			if !address.IsValid() {
				reply.reject = append(reply.reject, opt.raw...)
			} else if netip.AddrFrom4([4]byte(opt.value)) != address {
				reply.nak = appendOption(reply.nak, opt.kind, address.AsSlice())
			}
		default:
			reply.reject = append(reply.reject, opt.raw...)
		}
	}
	if o.server && !peer.IsValid() && len(reply.reject) == 0 && !o.suggested {
		reply.nak = appendOption(reply.nak, optionIPAddress, o.peer.AsSlice())
		o.suggested = true
	}
	if len(reply.reject) == 0 && len(reply.nak) == 0 && !o.server {
		o.local = local
		if peer.IsValid() {
			o.peer = peer
		}
	}
	return reply.reply()
}

func (o *ipcpOptions) adjust(code byte, options []option) error {
	for _, opt := range options {
		switch opt.kind {
		case optionIPAddress, optionIPAddresses:
			if code == configureReject {
				if !o.local.IsUnspecified() {
					o.addressOption = 0
				} else if opt.kind == optionIPAddress {
					o.addressOption = optionIPAddresses
				} else {
					return E.New("peer rejected IPv4 address negotiation")
				}
			} else if !o.server {
				if opt.kind == optionIPAddress && len(opt.value) == 4 {
					o.local = netip.AddrFrom4([4]byte(opt.value))
					o.addressOption = optionIPAddress
				} else if opt.kind == optionIPAddresses && len(opt.value) == 8 {
					o.local = netip.AddrFrom4([4]byte(opt.value))
					o.peer = netip.AddrFrom4([4]byte(opt.value[4:]))
					o.addressOption = optionIPAddresses
				}
			}
		case optionPrimaryDNS, optionSecondaryDNS:
			if o.server {
				continue
			}
			index := opt.kind - optionPrimaryDNS
			if code == configureReject || len(opt.value) != 4 || [4]byte(opt.value) == [4]byte{} {
				o.servers[index] = netip.Addr{}
			} else {
				o.servers[index] = netip.AddrFrom4([4]byte(opt.value))
			}
		}
	}
	return nil
}

func (o *ipcpOptions) configure(config *Configuration) {
	config.Local4, config.Peer4 = o.local, o.peer
	for _, kind := range []byte{optionPrimaryDNS, optionSecondaryDNS} {
		address := o.servers[kind-optionPrimaryDNS]
		if address.IsValid() && !address.IsUnspecified() && !slices.Contains(config.DNS, address) {
			config.DNS = append(config.DNS, address)
		}
	}
}
