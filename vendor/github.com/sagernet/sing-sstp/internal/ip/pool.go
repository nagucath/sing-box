package ip

import (
	"net/netip"
	"slices"
	"sync"

	"github.com/sagernet/sing-tun/gtcpip/header"
	E "github.com/sagernet/sing/common/exceptions"

	"go4.org/netipx"
)

type Pool struct {
	access    sync.Mutex
	addresses []netip.Prefix
	ranges    map[poolKey][]addressRange
	used      map[netip.Addr]*allocation
}

type poolKey struct {
	username string
	ipv4     bool
}

type addressRange struct {
	netipx.IPRange
	next netip.Addr
}

type Lease struct {
	Local4 netip.Addr
	Peer4  netip.Addr
	Local6 netip.Addr
	Peer6  netip.Addr
	ipv6   *allocation
}

type allocation struct {
	ranges  []addressRange
	aliases []netip.Addr
}

func NewPool(addresses []netip.Prefix, userPools map[string][]netip.Prefix) (*Pool, error) {
	if len(addresses) == 0 {
		return nil, E.New("missing server addresses")
	}
	pool := &Pool{
		addresses: addresses,
		ranges:    make(map[poolKey][]addressRange),
		used:      make(map[netip.Addr]*allocation),
	}
	var available netipx.IPSetBuilder
	for _, prefix := range addresses {
		r := netipx.RangeOfPrefix(prefix)
		start, end := r.From(), r.To()
		if prefix.Bits() <= start.BitLen()-2 {
			start = start.Next()
			if start.Is4() {
				end = end.Prev()
			}
		}
		if !prefix.IsValid() || start == end || prefix.Addr().Less(start) || end.Less(prefix.Addr()) {
			return nil, E.New("invalid server address or pool: ", prefix)
		}
		available.AddRange(netipx.IPRangeFrom(start, end))
	}
	for _, prefix := range addresses {
		available.Remove(prefix.Addr())
	}
	usable, err := available.IPSet()
	if err != nil {
		return nil, err
	}
	for username, prefixes := range userPools {
		for _, prefix := range prefixes {
			var assigned netipx.IPSetBuilder
			assigned.AddPrefix(prefix)
			assigned.Intersect(usable)
			addressSet, err := assigned.IPSet()
			if err != nil {
				return nil, E.Cause(err, "address pool for user ", username)
			}
			ranges := addressSet.Ranges()
			if len(ranges) == 0 {
				return nil, E.New("address pool ", prefix, " for user ", username, " has no usable addresses")
			}
			pool.addRanges(username, ranges)
			available.RemovePrefix(prefix)
		}
	}
	if len(userPools) != 0 {
		usable, err = available.IPSet()
		if err != nil {
			return nil, err
		}
	}
	pool.addRanges("", usable.Ranges())
	return pool, nil
}

func (p *Pool) addRanges(username string, ranges []netipx.IPRange) {
	for _, r := range ranges {
		key := poolKey{username, r.From().Is4()}
		p.ranges[key] = append(p.ranges[key], addressRange{r, r.From()})
	}
}

func (p *Pool) Acquire(username string) (Lease, error) {
	p.access.Lock()
	defer p.access.Unlock()
	var lease Lease
	lease.Local4, lease.Peer4, _ = p.acquire(username, true)
	var ranges []addressRange
	lease.Local6, lease.Peer6, ranges = p.acquire(username, false)
	if lease.Peer4.IsValid() {
		p.used[lease.Peer4] = nil
	}
	if lease.Peer6.IsValid() {
		lease.ipv6 = &allocation{ranges: ranges}
		p.used[lease.Peer6] = lease.ipv6
	}
	if !lease.Peer4.IsValid() && !lease.Peer6.IsValid() {
		return Lease{}, E.New("address pool exhausted")
	}
	return lease, nil
}

func (p *Pool) acquire(username string, ipv4 bool) (netip.Addr, netip.Addr, []addressRange) {
	ranges := p.ranges[poolKey{username, ipv4}]
	if len(ranges) == 0 {
		ranges = p.ranges[poolKey{ipv4: ipv4}]
	}
	for index := range ranges {
		r := &ranges[index]
		start := r.next
		for {
			address := r.next
			if address == r.To() {
				r.next = r.From()
			} else {
				r.next = address.Next()
			}
			if _, inUse := p.used[address]; !inUse {
				for _, prefix := range p.addresses {
					if prefix.Contains(address) {
						return prefix.Addr(), address, ranges
					}
				}
			}
			if r.next == start {
				break
			}
		}
	}
	return netip.Addr{}, netip.Addr{}, nil
}

func slaac(prefix, local netip.Addr) netip.Addr {
	address := prefix.As16()
	id := local.As16()
	copy(address[header.IIDOffsetInIPv6Address:], id[header.IIDOffsetInIPv6Address:])
	return netip.AddrFrom16(address)
}

func (p *Pool) ClaimIPv6(lease Lease, address netip.Addr) bool {
	if !netip.PrefixFrom(lease.Peer6, 64).Contains(address) {
		return false
	}
	p.access.Lock()
	defer p.access.Unlock()
	if owner, used := p.used[address]; used {
		return owner == lease.ipv6
	}
	if !slices.ContainsFunc(lease.ipv6.ranges, func(r addressRange) bool {
		return r.Contains(address)
	}) {
		return false
	}
	p.used[address] = lease.ipv6
	lease.ipv6.aliases = append(lease.ipv6.aliases, address)
	return true
}

func (p *Pool) Release(lease Lease) {
	p.access.Lock()
	defer p.access.Unlock()
	delete(p.used, lease.Peer4)
	delete(p.used, lease.Peer6)
	if lease.ipv6 != nil {
		for _, address := range lease.ipv6.aliases {
			delete(p.used, address)
		}
	}
}
