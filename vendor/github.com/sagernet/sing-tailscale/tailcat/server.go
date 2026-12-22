package tailcat

import (
	"bytes"
	"context"
	"crypto/rand"
	"net/netip"
	"slices"
	"sync/atomic"

	"github.com/sagernet/sing-tailscale/internal/engine"
	"github.com/sagernet/sing-tailscale/internal/peer"
	"github.com/sagernet/sing-tailscale/internal/policy"
	"github.com/sagernet/sing-tailscale/key"
	"github.com/sagernet/sing-tailscale/tailcat/identity"
	"github.com/sagernet/sing/common"
	E "github.com/sagernet/sing/common/exceptions"
)

var serverPolicy = common.Must1(policy.New([]policy.Rule{{
	SrcIPs:   []string{"::/0"},
	IPProto:  []int{6, 17},
	DstPorts: []policy.NetPortRange{{IP: "::/0", Ports: policy.PortRange{Last: 65535}}},
}}, nil))

type ServerOptions struct {
	Context      context.Context
	Environment  Environment
	NewStack     func(StackOptions) (Stack, error)
	PrivateKey   key.NodePrivate
	PresharedKey [32]byte
	DERP         DERPOptions
	Users        []User
}

type User struct {
	Name      string
	PublicKey key.NodePublic
}

type Server struct {
	endpoint
	discoKey key.DiscoPrivate
	users    map[netip.Addr]User
	requests chan request
	byNode   map[key.NodePublic]int
	session  atomic.Pointer[session]
}

type request struct {
	node  key.NodePublic
	disco key.DiscoPublic
}

func NewServer(options ServerOptions) (*Server, error) {
	if options.PrivateKey.IsZero() {
		return nil, E.New("missing private key")
	}
	e, err := newEndpoint(options.Context, options.Environment, options.NewStack, options.PrivateKey, options.PresharedKey, options.DERP, "server")
	if err != nil {
		return nil, err
	}
	users := make(map[netip.Addr]User, len(options.Users))
	for _, user := range options.Users {
		users[identity.Address(user.PublicKey)] = user
	}
	return &Server{
		endpoint: e,
		discoKey: identity.DiscoKey(options.PrivateKey),
		users:    users,
		requests: make(chan request, 64),
		byNode:   make(map[key.NodePublic]int),
	}, nil
}

func (srv *Server) Start(ctx context.Context) error {
	s, err := newSession(ctx, &srv.endpoint, "tailcat-server", srv.discoKey, engine.Config{
		Addresses:       []netip.Prefix{netip.PrefixFrom(srv.address, 128)},
		AdvertiseRoutes: []netip.Prefix{allIPv6},
		Policy:          serverPolicy,
	}, srv)
	if err != nil {
		return err
	}
	srv.session.Store(s)
	return nil
}

func (srv *Server) Close() error {
	s := srv.session.Swap(nil)
	if s == nil {
		return nil
	}
	return s.close()
}

func (srv *Server) SetSuspended(suspended bool) {
	if s := srv.session.Load(); s != nil {
		s.setSuspended(suspended)
	}
}

func (srv *Server) DiscoKey() key.DiscoPublic {
	return srv.discoKey.Public()
}

func (srv *Server) HasNodeKey(publicKey key.NodePublic) bool {
	user, loaded := srv.users[identity.Address(publicKey)]
	return loaded && user.PublicKey == publicKey || srv.privateKey.Public() == publicKey
}

func (srv *Server) UserName(source netip.Addr) string {
	return srv.users[source].Name
}

func (srv *Server) InboundDestination(destination netip.Addr) netip.Addr {
	if destination == srv.address {
		return netip.IPv6Loopback()
	}
	return unmapNAT64(destination)
}

func (srv *Server) Peers() []key.NodePublic {
	s := srv.session.Load()
	if s == nil {
		return nil
	}
	return s.peers()
}

func (srv *Server) allow(publicKey key.NodePublic) bool {
	return len(srv.users) == 0 || srv.users[identity.Address(publicKey)].PublicKey == publicKey
}

func (srv *Server) receive(source key.NodePublic, packet []byte) bool {
	if !bytes.HasPrefix(packet, []byte(meowPrefix)) {
		return false
	}
	payload, found := bytes.CutPrefix(packet, []byte(meowPing))
	if !found || len(payload) < 64 || source.IsZero() || key.NodePublic(payload) != source || !srv.allow(source) {
		return true
	}
	disco := key.DiscoPublic(payload[32:])
	if disco.IsZero() {
		return true
	}
	select {
	case srv.requests <- request{source, disco}:
	default:
	}
	return true
}

func (srv *Server) run(s *session) {
	var id [16]byte
	rand.Read(id[:])
	reply := append([]byte(meowPong), id[:]...)
	for {
		select {
		case <-s.ctx.Done():
			return
		case <-s.refresh:
			if s.suspended.Load() {
				continue
			}
			for _, node := range s.peers() {
				s.engine.Discover(node)
			}
		case req := <-srv.requests:
			err := srv.register(s, req)
			if err != nil {
				s.logger.Error(E.Cause(err, "register Tailcat client ", req.node))
				continue
			}
			err = s.engine.SendDERP(s.derp.regionID, req.node, reply)
			if err != nil {
				s.logger.Debug(E.Cause(err, "reply to Tailcat client ", req.node))
			}
		}
	}
}

func (srv *Server) register(s *session, req request) error {
	index, loaded := srv.byNode[req.node]
	var restart bool
	err := s.update(func(config *engine.Config) bool {
		if loaded {
			if config.Transport.Peers[index].DiscoKey == req.disco {
				return false
			}
			config.Transport.Peers = slices.Clone(config.Transport.Peers)
			config.Transport.Peers[index].DiscoKey = req.disco
			restart = true
			return true
		}
		index = len(config.Transport.Peers)
		addresses := []netip.Prefix{prefix(req.node)}
		config.Transport.Peers = append(config.Transport.Peers, peer.Config{
			Key:          req.node,
			DiscoKey:     req.disco,
			HomeDERP:     s.derp.regionID,
			Addresses:    addresses,
			AllowedIPs:   addresses,
			PresharedKey: srv.presharedKey,
		})
		return true
	})
	if err != nil {
		return err
	}
	switch {
	case !loaded:
		srv.byNode[req.node] = index
		s.logger.Info("client ", req.node, " connected")
	case restart:
		s.engine.RestartPeer(req.node)
		s.logger.Info("client ", req.node, " reconnected")
	}
	s.engine.Discover(req.node)
	return nil
}
