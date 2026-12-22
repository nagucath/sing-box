package derp

import (
	"context"
	"encoding/hex"
	"net/netip"
	"strings"
	"sync"

	"github.com/sagernet/sing-tailscale/key"
	"github.com/sagernet/sing/common/buf"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
)

type ServerOptions struct {
	Context    context.Context
	Logger     logger.ContextLogger
	PrivateKey key.NodePrivate
	MeshKey    MeshKey
	Admission  Admission
	Home       string
	Lookup     func(ctx context.Context, domain string) ([]netip.Addr, error)
}

type Server struct {
	ctx      context.Context
	cancel   context.CancelFunc
	options  ServerOptions
	public   key.NodePublic
	wait     sync.WaitGroup
	access   sync.Mutex
	clients  map[key.NodePublic]*serverConn
	watchers map[*serverConn]struct{}
	remote   map[key.NodePublic]outbox
	sentTo   map[key.NodePublic]map[*serverConn]struct{}
}

func NewServer(options ServerOptions) (*Server, error) {
	if options.Home != "" && options.Home != "blank" && !strings.HasPrefix(options.Home, "http://") && !strings.HasPrefix(options.Home, "https://") {
		return nil, E.New("invalid DERP home: ", options.Home)
	}
	ctx, cancel := context.WithCancel(options.Context)
	return &Server{
		ctx:      ctx,
		cancel:   cancel,
		options:  options,
		public:   options.PrivateKey.Public(),
		clients:  make(map[key.NodePublic]*serverConn),
		watchers: make(map[*serverConn]struct{}),
		remote:   make(map[key.NodePublic]outbox),
		sentTo:   make(map[key.NodePublic]map[*serverConn]struct{}),
	}, nil
}

type MeshKey [32]byte

func ParseMeshKey(value string) (MeshKey, error) {
	var meshKey MeshKey
	if hex.DecodedLen(len(value)) != len(meshKey) {
		return MeshKey{}, E.New("DERP mesh key must contain 64 hex digits")
	}
	_, err := hex.Decode(meshKey[:], []byte(value))
	if err != nil {
		return MeshKey{}, E.New("DERP mesh key must contain 64 hex digits")
	}
	return meshKey, nil
}

func (k MeshKey) IsZero() bool {
	return k == MeshKey{}
}

func (k MeshKey) String() string {
	return hex.EncodeToString(k[:])
}

func (s *Server) Close() error {
	s.access.Lock()
	s.cancel()
	s.access.Unlock()
	s.wait.Wait()
	return nil
}

func (s *Server) register(peer *serverConn) {
	s.access.Lock()
	defer s.access.Unlock()
	if previous := s.clients[peer.key]; previous != nil {
		previous.cancel()
	}
	s.clients[peer.key] = peer
	for watcher := range s.watchers {
		watcher.notify(peer.present)
	}
}

func (s *Server) unregister(peer *serverConn) {
	s.access.Lock()
	defer s.access.Unlock()
	delete(s.watchers, peer)
	for source := range peer.sources {
		delete(s.sentTo[source], peer)
		if len(s.sentTo[source]) == 0 {
			delete(s.sentTo, source)
		}
	}
	if s.clients[peer.key] != peer {
		return
	}
	delete(s.clients, peer.key)
	gone := packetFrame(peerGone, peer.key, []byte{0})
	for watcher := range s.watchers {
		watcher.notify(gone)
	}
	s.disconnected(peer.key)
}

func (s *Server) disconnected(source key.NodePublic) {
	if s.clients[source] != nil || s.remote[source] != nil {
		return
	}
	gone := packetFrame(peerGone, source, []byte{0})
	for peer := range s.sentTo[source] {
		delete(peer.sources, source)
		peer.outgoing.enqueue(gone)
	}
	delete(s.sentTo, source)
}

func (s *Server) handle(peer *serverConn, packet *buf.Buffer) error {
	s.access.Lock()
	defer s.access.Unlock()
	f := frame(packet.Bytes())
	switch f[0] {
	case sendPacket:
		destination := key.NodePublic(f.payload())
		if recipient := s.clients[destination]; recipient != nil {
			f[0] = recvPacket
			copy(f.payload(), peer.key[:])
			s.deliver(peer.key, recipient, packet)
			return nil
		}
		if route := s.remote[destination]; route != nil {
			packet.Advance(headerSize)
			prependPacket(packet, forwardPacket, peer.key)
			route.write(packet)
			return nil
		}
		peer.outgoing.enqueue(packetFrame(peerGone, destination, []byte{1}))
	case forwardPacket, watchConns, closePeer:
		if !peer.mesh {
			packet.Release()
			return E.New("DERP mesh authorization required")
		}
		s.handleMesh(peer, packet)
		return nil
	}
	packet.Release()
	return nil
}

func (s *Server) deliver(source key.NodePublic, recipient *serverConn, packet *buf.Buffer) {
	if !recipient.outgoing.write(packet) {
		return
	}
	if _, known := recipient.sources[source]; known {
		return
	}
	if s.clients[source] == nil && s.remote[source] == nil {
		return
	}
	if s.sentTo[source] == nil {
		s.sentTo[source] = make(map[*serverConn]struct{})
	}
	s.sentTo[source][recipient] = struct{}{}
	recipient.sources[source] = struct{}{}
}
