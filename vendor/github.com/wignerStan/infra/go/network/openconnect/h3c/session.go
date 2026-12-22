package h3c

import (
	"bufio"
	"bytes"
	"context"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	E "github.com/sagernet/sing/common/exceptions"
)

type Session struct {
	readDoneOnce      sync.Once
	starting          bool
	client            *Client
	onPacket          func(context.Context, []byte)
	onReady           func()
	state             *Authentication
	ctx               context.Context
	cancel            context.CancelFunc
	mu, write         sync.Mutex
	conn              net.Conn
	configuration     Configuration
	ready             atomic.Bool
	closed            bool
	done              chan error
	readDone          chan struct{}
	stopOnce          sync.Once
	heartbeatDone     chan struct{}
	heartbeatInterval time.Duration
	heartbeatMisses   atomic.Int32
}

// NewSession binds authenticated state to packet and ready callbacks.
// Packet ownership passes to onPacket, which must honor its context.
// onReady must return; Close waits for admitted setup and callbacks.
func (f *Client) NewSession(ctx context.Context, state *Authentication, onPacket func(context.Context, []byte), onReady func()) (*Session, error) {
	if state == nil || state.frontend != f || onPacket == nil {
		return nil, E.Extend(ErrProtocolNotSupported, "invalid H3C session binding")
	}
	ctx, cancel := context.WithCancel(ctx)
	return &Session{client: f, state: state, ctx: ctx, cancel: cancel, onPacket: onPacket, onReady: onReady, done: make(chan error, 1), readDone: make(chan struct{})}, nil
}
func (s *Session) Start() error {
	s.mu.Lock()
	if s.closed {
		starting := s.starting
		s.mu.Unlock()
		if !starting {
			s.endRead()
		}
		return ErrClosed
	}
	if s.starting {
		s.mu.Unlock()
		return ErrAlreadyStarted
	}
	s.starting = true
	s.mu.Unlock()
	bounded, cancel := context.WithTimeout(s.ctx, 20*time.Second)
	defer cancel()
	address := s.client.serverURL.Host
	if s.client.serverURL.Port() == "" {
		address = net.JoinHostPort(s.client.serverURL.Hostname(), "443")
	}
	conn, tlsState, err := s.state.frontend.dialTLS(bounded, address)
	if err != nil {
		s.endRead()
		return err
	}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		conn.Close()
		s.endRead()
		return ErrClosed
	}
	s.conn = conn
	s.mu.Unlock()
	fail := func(err error) error { conn.Close(); s.endRead(); return err }
	if tlsState.NegotiatedProtocol != "" && tlsState.NegotiatedProtocol != "http/1.1" {
		return fail(E.Extend(ErrProtocolNotSupported, "H3C requires HTTP/1.1"))
	}
	if err = conn.SetDeadline(time.Now().Add(20 * time.Second)); err != nil {
		return fail(err)
	}
	r := &http.Request{Method: "NET_EXTEND", URL: s.client.serverURL, Host: s.client.serverURL.Host, Header: make(http.Header)}
	r.URL = cloneH3CURL(s.client.serverURL)
	r.URL.Path = "/"
	r.URL.RawPath = ""
	r.URL.RawQuery = ""
	agent := s.client.options.UserAgent
	if agent == "" {
		agent = UserAgent
	}
	r.Header.Set("User-Agent", agent)
	for _, cookie := range s.state.jar.Cookies(s.client.serverURL) {
		r.AddCookie(cookie)
	}
	if r.Header.Get("Cookie") == "" {
		return fail(markTerminal(ErrAuthenticationFailed))
	}
	if err = r.Write(conn); err != nil {
		return fail(err)
	}
	reader := bufio.NewReaderSize(conn, 8192)
	response, err := readH3CUpgrade(reader)
	if err != nil {
		return fail(err)
	}
	// H3C gateways also use 536 (Invalid user ID) when their session cookie
	// has expired. This is an authentication rejection, not a framing error.
	if response.StatusCode == http.StatusUnauthorized || response.StatusCode == http.StatusForbidden || response.StatusCode == 536 {
		return fail(markTerminal(ErrAuthenticationFailed))
	}
	if response.StatusCode != 200 || response.ContentLength > 0 || len(response.TransferEncoding) > 0 {
		return fail(E.Extend(ErrProtocolNotSupported, "H3C NET_EXTEND rejected or has an unexpected body"))
	}
	configuration, err := parseH3CConfiguration(response.Header, s.client.options.MTU)
	if err != nil {
		return fail(markTerminal(err))
	}
	interval := 30 * time.Second
	if raw := response.Header.Get("KEEPALIVETIME"); raw != "" {
		seconds, parseErr := strconv.Atoi(strings.TrimSpace(raw))
		if parseErr != nil || seconds < 1 || seconds > 86400 {
			return fail(markTerminal(E.Extend(ErrConfiguration, "invalid H3C keepalive interval")))
		}
		interval = time.Duration(seconds) * time.Second
	}
	if err = conn.SetDeadline(time.Time{}); err != nil {
		return fail(err)
	}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return fail(ErrClosed)
	}
	s.configuration = configuration
	s.heartbeatInterval = interval
	s.heartbeatDone = make(chan struct{})
	s.ready.Store(true)
	s.mu.Unlock()
	if s.onReady != nil {
		s.onReady()
	}
	go s.receive(reader)
	go s.heartbeat()
	go func() {
		select {
		case <-s.ctx.Done():
			s.Fail(s.ctx.Err())
		case <-s.readDone:
		}
	}()
	return nil
}
func cloneH3CURL(u *url.URL) *url.URL { v := *u; return &v }

func readH3CUpgrade(reader *bufio.Reader) (*http.Response, error) {
	var data []byte
	for {
		line, err := reader.ReadSlice('\n')
		if err != nil {
			return nil, E.Extend(ErrProtocolNotSupported, "H3C upgrade header read failed")
		}
		if len(data)+len(line) > 65536 {
			return nil, E.Extend(ErrProtocolNotSupported, "H3C upgrade headers exceed 64 KiB")
		}
		data = append(data, line...)
		if bytes.Equal(line, []byte("\r\n")) {
			break
		}
	}
	return http.ReadResponse(bufio.NewReader(bytes.NewReader(data)), nil)
}
func parseH3CConfiguration(headers http.Header, mtu uint32) (Configuration, error) {
	ip, err := netip.ParseAddr(headers.Get("IPADDRESS"))
	if err != nil || !ip.Is4() || ip.IsUnspecified() {
		return Configuration{}, E.Extend(ErrConfiguration, "H3C assigned IPv4 is invalid")
	}
	bits, err := strconv.Atoi(headers.Get("SUBNETMASK"))
	if err != nil || bits < 0 || bits > 32 {
		return Configuration{}, E.Extend(ErrConfiguration, "H3C subnet mask is invalid")
	}
	if mtu == 0 {
		mtu = 1400
	}
	if mtu > 65535 {
		return Configuration{}, E.Extend(ErrConfiguration, "H3C MTU exceeds frame limit")
	}
	configuration := Configuration{MTU: mtu, Addresses: []netip.Prefix{netip.PrefixFrom(ip, bits)}}
	for _, raw := range strings.Split(headers.Get("ROUTES"), ";") {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		prefix, e := netip.ParsePrefix(raw)
		if e != nil || !prefix.Addr().Is4() {
			return Configuration{}, E.Extend(ErrConfiguration, "invalid H3C IPv4 route")
		}
		configuration.Routes = append(configuration.Routes, prefix.Masked())
	}
	return configuration, nil
}
func (s *Session) receive(reader io.Reader) {
	defer s.endRead()
	for {
		frame, err := readH3CFrame(reader)
		if err != nil {
			s.Fail(err)
			return
		}
		s.heartbeatMisses.Store(0)
		switch frame.kind {
		case h3cHeartbeat:
			if len(frame.payload) != 0 || (frame.subtype != h3cHeartbeatRequest && frame.subtype != h3cHeartbeatResponse) {
				s.Fail(E.Extend(ErrInvalidFrame, "invalid H3C heartbeat"))
				return
			}
			if frame.subtype == h3cHeartbeatRequest {
				if err = s.writeFrame(h3cHeartbeat, h3cHeartbeatResponse, nil); err != nil {
					s.Fail(err)
					return
				}
			}
		case h3cData:
			if frame.subtype != 0 || !validH3CIPv4(frame.payload) {
				s.Fail(E.Extend(ErrInvalidFrame, "invalid H3C IPv4 data frame"))
				return
			}
			s.onPacket(s.ctx, frame.payload)
		default:
			// Consume complete frames before dispatch. Unknown control messages
			// must not shift the boundary of the following IP packet.
			if frame.kind == 4 {
				s.Fail(markTerminal(E.Extend(ErrAuthenticationFailed, "gateway forced H3C logout")))
				return
			}
			if frame.kind == 3 && frame.subtype == 2 {
				s.Fail(E.Extend(ErrInvalidFrame, "H3C network configuration changed; reopen the tunnel"))
				return
			}
		}
	}
}

func (s *Session) heartbeat() {
	defer close(s.heartbeatDone)
	ticker := time.NewTicker(s.heartbeatInterval)
	defer ticker.Stop()
	for {
		select {
		case <-s.ctx.Done():
			return
		case <-ticker.C:
			if s.heartbeatMisses.Add(1) > 5 {
				s.Fail(ErrHeartbeatTimeout)
				return
			}
			if err := s.writeFrame(h3cHeartbeat, h3cHeartbeatRequest, nil); err != nil {
				s.Fail(err)
				return
			}
		}
	}
}

func (s *Session) writeFrame(kind, subtype byte, payload []byte) error {
	s.write.Lock()
	defer s.write.Unlock()
	if !s.ready.Load() {
		return ErrDataChannelNotReady
	}
	if err := s.conn.SetWriteDeadline(time.Now().Add(20 * time.Second)); err != nil {
		return err
	}
	err := writeH3CFrame(s.conn, kind, subtype, payload)
	clearErr := s.conn.SetWriteDeadline(time.Time{})
	if err != nil {
		return err
	}
	return clearErr
}

// WritePackets writes IPv4 packets without retaining or modifying caller bytes.
func (s *Session) WritePackets(packets [][]byte) error {
	if !s.ready.Load() {
		return ErrDataChannelNotReady
	}
	for _, packet := range packets {
		if len(packet) > int(s.configuration.MTU) || !validH3CIPv4(packet) {
			return E.Extend(ErrProtocolNotSupported, "invalid outbound H3C IPv4 packet")
		}
		if err := s.writeFrame(h3cData, 0, packet); err != nil {
			s.Fail(err)
			return err
		}
	}
	return nil
}
func (s *Session) Fail(err error) {
	s.stopOnce.Do(func() {
		s.ready.Store(false)
		s.cancel()
		s.mu.Lock()
		s.closed = true
		conn := s.conn
		s.mu.Unlock()
		if conn != nil {
			conn.Close()
		}
		s.done <- err
	})
}
func (s *Session) endRead() { s.readDoneOnce.Do(func() { close(s.readDone) }) }
func (s *Session) Close() error {
	s.mu.Lock()
	s.closed = true
	starting := s.starting
	s.mu.Unlock()
	if !starting {
		s.endRead()
	}
	s.Fail(ErrClosed)
	<-s.readDone
	s.mu.Lock()
	heartbeatDone := s.heartbeatDone
	s.mu.Unlock()
	if heartbeatDone != nil {
		<-heartbeatDone
	}
	return nil
}
func (s *Session) Done() <-chan error { return s.done }
func (s *Session) Ready() bool        { return s.ready.Load() }
func (s *Session) Configuration() Configuration {
	s.mu.Lock()
	defer s.mu.Unlock()
	configuration := s.configuration
	configuration.Addresses = append([]netip.Prefix(nil), configuration.Addresses...)
	configuration.Routes = append([]netip.Prefix(nil), configuration.Routes...)
	return configuration
}
