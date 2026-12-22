package ppp

import (
	"net/netip"
	"slices"
	"time"

	"github.com/sagernet/sing-sstp/internal/auth"
	"github.com/sagernet/sing-tun/gtcpip/header"
	E "github.com/sagernet/sing/common/exceptions"
)

var ErrTerminated = E.New("PPP link terminated")

type Options struct {
	Authentication auth.Config
	MTU            uint32
	Send           func(protocol uint16, payload []byte) error
}

type NetworkOptions struct {
	IPv4   bool
	IPv6   bool
	MPPE   bool
	Local4 netip.Addr
	Peer4  netip.Addr
	Local6 netip.Addr
	Peer6  netip.Addr
	DNS    []netip.Addr
	WINS   []netip.Addr
}

type Configuration struct {
	MTU         uint32
	IPv4Pending bool
	IPv6Pending bool
	Local4      netip.Addr
	Peer4       netip.Addr
	Local6      netip.Addr
	Peer6       netip.Addr
	DNS         []netip.Addr
}

type Link struct {
	write           func(uint16, []byte) error
	lcp             controlProtocol
	ipcp            controlProtocol
	ipv6cp          controlProtocol
	ccp             controlProtocol
	lcpOptions      lcpOptions
	ipcpOptions     ipcpOptions
	ipv6cpOptions   ipv6cpOptions
	mppe            ccp
	authentication  auth.Config
	authProtocol    uint16
	exchange        *auth.Exchange
	authRetry       authRetry
	result          *auth.Result
	network         bool
	pendingProtocol uint16
	pendingRequest  []byte
}

func NewLink(options Options) *Link {
	l := &Link{write: options.Send, authentication: options.Authentication}
	l.lcpOptions.init(&l.authentication, options.MTU)
	l.lcp = controlProtocol{protocol: LCP, options: &l.lcpOptions}
	return l
}

func (l *Link) Start() error {
	return l.request(&l.lcp)
}

func (l *Link) StartNetwork(options NetworkOptions) error {
	if l.lcpOptions.mtu() < header.IPv6MinimumMTU {
		options.IPv6 = false
	}
	if !options.IPv4 && !options.IPv6 {
		return E.New("no usable PPP network protocol for MTU ", l.lcpOptions.mtu())
	}
	l.network = true
	l.mppe = ccp{sendKey: l.result.SendKey, receiveKey: l.result.ReceiveKey, lmKey: l.result.LMKey}
	l.ccp = controlProtocol{protocol: CCP, options: &l.mppe}
	if options.MPPE && l.mppe.available() {
		l.mppe.prepare(nil, true)
		err := l.request(&l.ccp)
		if err != nil {
			return err
		}
	}
	if options.IPv4 {
		l.ipcpOptions.init(options, l.authentication.Server)
		l.ipcp = controlProtocol{protocol: IPCP, options: &l.ipcpOptions}
		err := l.request(&l.ipcp)
		if err != nil {
			return err
		}
	}
	if options.IPv6 {
		l.ipv6cpOptions.local = newInterfaceID(options.Local6)
		l.ipv6cpOptions.peer = newInterfaceID(options.Peer6)
		if l.authentication.Server && l.ipv6cpOptions.local == (interfaceID{}) {
			l.ipv6cpOptions.local = randomInterfaceID()
		}
		l.ipv6cp = controlProtocol{protocol: IPv6CP, options: &l.ipv6cpOptions}
		err := l.request(&l.ipv6cp)
		if err != nil {
			return err
		}
	}
	if l.pendingRequest != nil {
		request := l.pendingRequest
		l.pendingRequest = nil
		return l.Handle(l.pendingProtocol, request)
	}
	return nil
}

func (l *Link) Framing() Framing {
	return l.lcpOptions.peerFraming
}

func (l *Link) Authenticated() *auth.Result {
	return l.result
}

func (l *Link) Configuration() Configuration {
	config := Configuration{
		MTU:         uint32(l.lcpOptions.mtu()),
		IPv4Pending: !l.ipcp.deadline.IsZero(),
		IPv6Pending: !l.ipv6cp.deadline.IsZero(),
	}
	if l.mppe.requested() && !l.ccp.deadline.IsZero() {
		config.IPv4Pending = l.ipcp.state != stopped
		config.IPv6Pending = l.ipv6cp.state != stopped
		return config
	}
	if l.MPPE() != nil {
		config.MTU -= MPPEOverhead
	}
	if l.ipcp.opened() {
		l.ipcpOptions.configure(&config)
	}
	if l.ipv6cp.opened() {
		config.Local6 = l.ipv6cpOptions.local.linkLocal()
		config.Peer6 = l.ipv6cpOptions.peer.linkLocal()
	}
	return config
}

func (l *Link) Handle(protocol uint16, payload []byte) error {
	if protocol == LCP {
		return l.handleControl(&l.lcp, payload)
	}
	if !l.lcp.opened() {
		return nil
	}
	if l.authProtocol != 0 && protocol == l.authProtocol {
		return l.handleAuthentication(payload)
	}
	if !l.network {
		if l.exchange != nil && (protocol == IPCP || protocol == IPv6CP || protocol == CCP) && len(payload) >= 4 && payload[0] == configureRequest {
			if result := l.exchange.NetworkStarted(); result != nil {
				l.pendingProtocol = protocol
				l.pendingRequest = slices.Clone(payload)
				return l.finishAuthentication(result)
			}
		}
		return nil
	}
	switch protocol {
	case IPCP:
		if l.ipcp.options != nil {
			return l.handleControl(&l.ipcp, payload)
		}
	case IPv6CP:
		if l.ipv6cp.options != nil {
			return l.handleControl(&l.ipv6cp, payload)
		}
	case CCP:
		return l.handleControl(&l.ccp, payload)
	}
	return l.rejectProtocol(protocol, payload)
}

func (l *Link) Deadline() time.Time {
	next := l.authRetry.deadline
	for _, c := range []*controlProtocol{&l.lcp, &l.ipcp, &l.ipv6cp, &l.ccp} {
		if !c.deadline.IsZero() && (next.IsZero() || c.deadline.Before(next)) {
			next = c.deadline
		}
	}
	return next
}

func (l *Link) Tick(now time.Time) error {
	for _, c := range []*controlProtocol{&l.lcp, &l.ipcp, &l.ipv6cp, &l.ccp} {
		if c.deadline.IsZero() || c.deadline.After(now) {
			continue
		}
		err := l.request(c)
		if err != nil {
			return err
		}
	}
	if !l.authRetry.deadline.IsZero() && !l.authRetry.deadline.After(now) {
		if l.authRetry.attempts >= maxConfigure {
			return E.New("PPP authentication timed out")
		}
		l.authRetry.attempts++
		l.authRetry.deadline = now.Add(restartInterval)
		return l.send(l.authProtocol, l.authRetry.packet)
	}
	return nil
}

func (l *Link) Terminate() error {
	l.lcp.state = closing
	l.lcp.deadline = time.Time{}
	return l.sendControl(LCP, terminateRequest, l.lcp.nextID(), nil)
}

func (l *Link) Close() error {
	l.authRetry = authRetry{}
	if l.exchange != nil {
		err := l.exchange.Close()
		l.exchange = nil
		return err
	}
	return nil
}
