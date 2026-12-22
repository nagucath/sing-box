package control

import (
	"net/netip"
	"net/url"
)

type DNSConfig struct {
	Resolvers           []Resolver
	Routes              map[string][]Resolver
	FallbackResolvers   []Resolver
	Domains             []string
	Proxied             bool
	CertDomains         []string
	ExtraRecords        []DNSRecord
	ExitNodeFilteredSet []string
}

type Resolver struct {
	Addr                string
	BootstrapResolution []netip.Addr
	UseWithExitNode     bool
}

func (r Resolver) String() string {
	if ip, err := netip.ParseAddr(r.Addr); err == nil {
		return ip.String()
	}
	if address, err := netip.ParseAddrPort(r.Addr); err == nil {
		return address.String()
	}
	if u, err := url.Parse(r.Addr); err == nil && u.Scheme != "" && u.Hostname() != "" {
		return u.Scheme + "://" + u.Host
	}
	return "<invalid resolver>"
}

type DNSRecord struct {
	Name  string
	Type  string
	Value string
}
