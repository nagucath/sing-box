package transport

import (
	"context"
	"crypto/tls"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"

	"github.com/sagernet/sing-tailscale/derp"
	"github.com/sagernet/sing-tailscale/internal/peer"
	"github.com/sagernet/sing-tailscale/key"
	"github.com/sagernet/sing-wireguard"
	"github.com/sagernet/sing-wireguard/udp"
	"github.com/sagernet/sing/common/control"
	"github.com/sagernet/sing/common/logger"
	N "github.com/sagernet/sing/common/network"
)

const (
	PacketFrontHeadroom = wireguard.HeaderSize + max(geneveSize, derp.PacketHeadroom)
	PacketRearHeadroom  = wireguard.Tailroom
)

type Environment struct {
	Logger          logger.ContextLogger
	DERPDialer      N.Dialer
	DirectDialer    N.Dialer
	Lookup          func(context.Context, string) ([]netip.Addr, error)
	TLSConfig       *tls.Config
	ListenPacket    func(context.Context, string, netip.AddrPort) (net.PacketConn, error)
	UDPListener     udp.Listener
	UDPDetour       N.Dialer
	InterfaceFinder control.InterfaceFinder
	DefaultGateway  func() netip.Addr
}

type Options struct {
	Environment
	Context                    context.Context
	PrivateKey                 key.NodePrivate
	DiscoKey                   key.DiscoPrivate
	ListenPort                 uint16
	HomeDERP                   int
	MTU                        uint32
	InboundHeadroom            int
	RelayServerPort            *uint16
	RelayServerStaticEndpoints []netip.AddrPort
	AppName                    string
	OnNetworkChange            func(NetworkInfo)
	ControlStreaming           func() bool
	OnDERPPacket               func(int, key.NodePublic, []byte) bool
}

type Config struct {
	Peers               []peer.Config
	DERPMap             *derp.Map
	RelayClientDisabled bool
	RelayServerDisabled bool
	UPnPDisabled        bool
}

type Transport struct {
	ctx         context.Context
	env         Environment
	listenPort  uint16
	port        uint16
	mtu         int
	headroom    int
	cancel      context.CancelFunc
	wait        sync.WaitGroup
	active      atomic.Pointer[binding]
	receive     func([]wireguard.Datagram)
	rebind      func(context.Context) error
	derp        *derp.Client
	onDERP      func(int, key.NodePublic, []byte) bool
	privateKey  key.DiscoPrivate
	publicKey   key.DiscoPublic
	nodeKey     key.NodePublic
	peers       atomic.Pointer[peerIndex]
	indexAccess sync.Mutex
	pending     *update
	network     *networkSurvey
	relay       *relayServer
}

func New(options Options) *Transport {
	if options.Logger == nil {
		options.Logger = logger.NOP()
	}
	t := &Transport{
		ctx:        options.Context,
		listenPort: options.ListenPort,
		mtu:        max(1500, int(options.MTU)+wireguard.HeaderSize+geneveSize+wireguard.Tailroom),
		headroom:   max(0, options.InboundHeadroom-wireguard.HeaderSize),
		env:        options.Environment,
		onDERP:     options.OnDERPPacket,
		privateKey: options.DiscoKey,
		publicKey:  options.DiscoKey.Public(),
		nodeKey:    options.PrivateKey.Public(),
	}
	t.peers.Store(&peerIndex{})
	if options.RelayServerPort != nil {
		t.relay = newRelayServer(*options.RelayServerPort, options.RelayServerStaticEndpoints)
	}
	t.derp = derp.NewClient(derp.ClientOptions{
		Context:       t.ctx,
		Logger:        options.Logger,
		PrivateKey:    options.PrivateKey,
		AppName:       options.AppName,
		Dialer:        options.DERPDialer,
		Lookup:        options.Lookup,
		TLSConfig:     options.TLSConfig,
		FrontHeadroom: t.headroom,
		OnPacket:      t.receiveDERP,
	})
	t.network = newNetworkSurvey(options.Environment, t.derp, options.OnNetworkChange, options.ControlStreaming)
	t.network.home = options.HomeDERP
	if t.relay != nil {
		t.network.onSurvey = t.relay.observe
	}
	return t
}

func (t *Transport) Resume(receive func([]wireguard.Datagram), rebind func(context.Context) error) error {
	ctx, cancel := context.WithCancel(t.ctx)
	t.cancel = cancel
	t.receive, t.rebind = receive, rebind
	t.derp.Resume()
	if err := t.Rebind(); err != nil {
		t.Suspend()
		return err
	}
	t.wait.Go(func() { t.network.run(ctx) })
	t.wait.Go(func() { t.maintain(ctx) })
	return nil
}

func (t *Transport) Suspend() {
	t.cancel()
	t.unbind()
	t.derp.Suspend()
	t.wait.Wait()
}

func (t *Transport) SendDERP(region int, node key.NodePublic, packet []byte) error {
	return t.derp.Send(region, node, packet)
}
