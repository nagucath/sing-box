package h3c

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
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
	readDoneOnce  sync.Once
	starting      bool
	client        *Client
	onPacket      func(context.Context, []byte)
	onReady       func()
	state         *Authentication
	ctx           context.Context
	cancel        context.CancelFunc
	mu, write     sync.Mutex
	conn          net.Conn
	configuration Configuration
	ready         atomic.Bool
	closed        bool
	done          chan error
	readDone      chan struct{}
	stopOnce      sync.Once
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
	if err = conn.SetDeadline(time.Time{}); err != nil {
		return fail(err)
	}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return fail(ErrClosed)
	}
	s.configuration = configuration
	s.ready.Store(true)
	s.mu.Unlock()
	if s.onReady != nil {
		s.onReady()
	}
	go s.receive(reader)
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
		var header [4]byte
		if _, err := io.ReadFull(reader, header[:]); err != nil {
			s.Fail(err)
			return
		}
		size := int(binary.BigEndian.Uint16(header[2:]))
		if header[0] != 1 || header[1] != 0 {
			// Reject the damaged stream, not the configured protocol. A caller
			// may reconnect; never try to resynchronize on untrusted packet bytes.
			s.Fail(fmt.Errorf("%w: header %x", ErrInvalidFrame, header))
			return
		}
		payload := make([]byte, size)
		if _, err := io.ReadFull(reader, payload); err != nil {
			s.Fail(err)
			return
		}
		if len(payload) == 0 || payload[0] == 2 {
			continue
		}
		if len(payload) < 20 || payload[0]>>4 != 4 || int(binary.BigEndian.Uint16(payload[2:4])) != len(payload) {
			s.Fail(E.Extend(ErrInvalidFrame, "invalid H3C IPv4 packet"))
			return
		}
		s.onPacket(s.ctx, payload)
	}
}

// WritePackets writes IPv4 packets without retaining or modifying caller bytes.
func (s *Session) WritePackets(packets [][]byte) error {
	s.write.Lock()
	defer s.write.Unlock()
	if !s.ready.Load() {
		return ErrDataChannelNotReady
	}
	for _, packet := range packets {
		payload := packet
		if len(payload) < 20 || len(payload) > int(s.configuration.MTU) || payload[0]>>4 != 4 || int(binary.BigEndian.Uint16(payload[2:4])) != len(payload) {
			return E.Extend(ErrProtocolNotSupported, "invalid outbound H3C IPv4 packet")
		}
		frame := make([]byte, 4+len(payload))
		frame[0] = 1
		binary.BigEndian.PutUint16(frame[2:], uint16(len(payload)))
		copy(frame[4:], payload)
		for len(frame) > 0 {
			n, err := s.conn.Write(frame)
			if err != nil {
				s.Fail(err)
				return err
			}
			if n == 0 {
				return io.ErrShortWrite
			}
			frame = frame[n:]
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
