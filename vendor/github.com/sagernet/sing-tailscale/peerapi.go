package tailscale

import (
	"context"
	"encoding/base64"
	"io"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/sagernet/sing-tailscale/control"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"

	"github.com/miekg/dns"
)

type PeerAPICaller struct {
	Snapshot *Snapshot
	Node     *control.Node
	Source   netip.AddrPort
}

type peerAPICallerKey struct{}

func CallerFromRequest(request *http.Request) *PeerAPICaller {
	caller, _ := request.Context().Value(peerAPICallerKey{}).(*PeerAPICaller)
	return caller
}

type peerAPIServer struct {
	client *Client
	mux    *http.ServeMux
	server *http.Server
	conns  chan net.Conn
	done   chan struct{}
	close  func() error
}

func newPeerAPIServer(client *Client) *peerAPIServer {
	s := &peerAPIServer{
		client: client,
		mux:    http.NewServeMux(),
		conns:  make(chan net.Conn),
		done:   make(chan struct{}),
	}
	s.close = sync.OnceValue(func() error {
		close(s.done)
		if s.server == nil {
			return nil
		}
		return s.server.Close()
	})
	s.mux.HandleFunc("/{$}", func(http.ResponseWriter, *http.Request) {})
	s.mux.HandleFunc("/dns-query", s.serveDNS)
	return s
}

func (c *Client) HandlePeerAPI(pattern string, handler http.Handler) {
	c.peerAPI.mux.Handle(pattern, handler)
}

func (c *Client) ServePeerAPI(conn net.Conn, source, destination netip.AddrPort) {
	select {
	case c.peerAPI.conns <- &peerAPIConn{Conn: conn, source: source, destination: destination}:
	case <-c.peerAPI.done:
		conn.Close()
	}
}

func (s *peerAPIServer) start(ctx context.Context) {
	s.server = &http.Server{
		Handler:           s,
		ReadHeaderTimeout: 10 * time.Second,
		BaseContext:       func(net.Listener) context.Context { return ctx },
	}
	logger := s.client.runtime.Logger
	go func() {
		err := s.server.Serve((*peerAPIListener)(s))
		if !E.IsClosedOrCanceled(err) && err != http.ErrServerClosed {
			logger.Error(E.Cause(err, "serve peer API"))
		}
	}()
}

func (s *peerAPIServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	source, err := netip.ParseAddrPort(r.RemoteAddr)
	snapshot := s.client.Snapshot()
	peer := snapshot.PeerByIP(source.Addr())
	if err != nil || !snapshot.Online || peer == nil || peer.UnsignedPeerAPIOnly {
		http.Error(w, "peer access denied", http.StatusForbidden)
		return
	}
	if !validPeerAPIHost(r.Host, snapshot.Network.Self, peer) || r.Referer() != "" || r.Header.Get("Origin") != "" {
		http.Error(w, "invalid peer API request", http.StatusForbidden)
		return
	}
	caller := &PeerAPICaller{Snapshot: snapshot, Node: peer, Source: source}
	s.mux.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), peerAPICallerKey{}, caller)))
}

func validPeerAPIHost(host string, self *control.Node, peer *control.Node) bool {
	if host == "peer" {
		return true
	}
	hostAddress, err := netip.ParseAddrPort(host)
	if err != nil {
		return false
	}
	address := hostAddress.Addr()
	switch {
	case address.Is4() && peer.SelfNodeV4MasqAddrForThisPeer.IsValid():
		return address == peer.SelfNodeV4MasqAddrForThisPeer
	case address.Is6() && peer.SelfNodeV6MasqAddrForThisPeer.IsValid():
		return address == peer.SelfNodeV6MasqAddrForThisPeer
	}
	return slices.Contains(self.Addresses, netip.PrefixFrom(address, address.BitLen()))
}

const dnsMediaType = "application/dns-message"

func (s *peerAPIServer) serveDNS(writer http.ResponseWriter, request *http.Request) {
	exchange := s.client.runtime.ExchangePeerDNS
	if exchange == nil {
		http.NotFound(writer, request)
		return
	}
	caller := CallerFromRequest(request)
	snapshot := caller.Snapshot
	if !snapshot.IsSelfUntagged(caller.Node) && !snapshot.CanUseExitNode(caller.Source.Addr()) {
		http.Error(writer, "DNS access denied", http.StatusForbidden)
		return
	}
	var wire []byte
	var err error
	switch request.Method {
	case http.MethodGet:
		wire, err = base64.RawURLEncoding.DecodeString(request.URL.Query().Get("dns"))
	case http.MethodPost:
		contentType, _, _ := strings.Cut(request.Header.Get("Content-Type"), ";")
		if !strings.EqualFold(contentType, dnsMediaType) {
			writer.WriteHeader(http.StatusUnsupportedMediaType)
			return
		}
		wire, err = io.ReadAll(http.MaxBytesReader(writer, request.Body, dns.MaxMsgSize))
	default:
		writer.Header().Set("Allow", "GET, POST")
		writer.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	var query dns.Msg
	if err != nil || len(wire) > dns.MaxMsgSize || query.Unpack(wire) != nil || len(query.Question) != 1 || query.Response {
		writer.WriteHeader(http.StatusBadRequest)
		return
	}
	var reply *dns.Msg
	if snapshot.DNS.AllowExitQuery(query.Question[0].Name) {
		reply, err = exchange(request.Context(), caller.Source, &query)
		if err != nil {
			if !E.IsClosedOrCanceled(err) {
				s.client.runtime.Logger.ErrorContext(request.Context(), E.Cause(err, "exchange peer DNS query"))
			}
			reply = responseStatus(&query, dns.RcodeServerFailure)
		}
	} else {
		reply = responseStatus(&query, dns.RcodeRefused)
	}
	reply.Compress = true
	wire, err = reply.Pack()
	if err != nil {
		writer.WriteHeader(http.StatusInternalServerError)
		return
	}
	writer.Header().Set("Content-Type", dnsMediaType)
	writer.Write(wire)
}

type peerAPIListener peerAPIServer

func (l *peerAPIListener) Accept() (net.Conn, error) {
	select {
	case conn := <-l.conns:
		return conn, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}

func (l *peerAPIListener) Close() error {
	return nil
}

func (l *peerAPIListener) Addr() net.Addr {
	return &net.TCPAddr{Port: int(l.client.peerAPIPort)}
}

type peerAPIConn struct {
	net.Conn
	source      netip.AddrPort
	destination netip.AddrPort
}

func (c *peerAPIConn) LocalAddr() net.Addr {
	return M.SocksaddrFromNetIP(c.destination).TCPAddr()
}

func (c *peerAPIConn) RemoteAddr() net.Addr {
	return M.SocksaddrFromNetIP(c.source).TCPAddr()
}
