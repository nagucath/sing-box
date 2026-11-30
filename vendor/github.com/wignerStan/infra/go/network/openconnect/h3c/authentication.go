package h3c

import (
	"context"
	"crypto/tls"
	"encoding/xml"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/imroc/req/v3"
	E "github.com/sagernet/sing/common/exceptions"
)

const UserAgent = "SSLVPN-Client/7.0"

// Options supplies gateway settings and the caller's dial and TLS policy.
// DialContext must honor cancellation. VerifyConnection runs before protocol bytes.
type Options struct {
	Server      string
	Username    string
	Password    string
	AuthGroup   string
	UserAgent   string
	MTU         uint32
	TLSConfig   *tls.Config
	DialContext func(context.Context, string, string) (net.Conn, error)
}

// Client owns the browser transport for one H3C gateway.
type Client struct {
	options   Options
	serverURL *url.URL
	tlsConfig *tls.Config
	native    *req.Transport
}

// Authentication owns gateway cookies and performs logout once on Close.
type Authentication struct {
	frontend *Client
	http     *http.Client
	jar      http.CookieJar
	once     sync.Once
	closeErr error
}

// New validates gateway and TLS settings before opening connections.
func New(options Options) (*Client, error) {
	serverURL, err := url.Parse(options.Server)
	if err != nil || serverURL.Scheme != "https" || serverURL.Hostname() == "" || serverURL.User != nil || serverURL.RawQuery != "" || serverURL.Fragment != "" || (serverURL.Path != "" && serverURL.Path != "/") {
		return nil, E.Extend(ErrProtocolNotSupported, "H3C requires an HTTPS gateway origin")
	}
	if options.TLSConfig == nil {
		options.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	}
	if options.TLSConfig.MinVersion > tls.VersionTLS12 || options.TLSConfig.MaxVersion != 0 {
		return nil, E.Extend(ErrProtocolNotSupported, "H3C browser TLS supports the default TLS version policy")
	}
	if len(options.TLSConfig.Certificates) != 0 || options.TLSConfig.GetClientCertificate != nil {
		return nil, E.Extend(ErrProtocolNotSupported, "H3C client certificates are unsupported")
	}
	if options.DialContext == nil {
		options.DialContext = (&net.Dialer{}).DialContext
	}
	client := &Client{options: options, serverURL: serverURL, tlsConfig: options.TLSConfig.Clone()}
	config := client.tlsConfig.Clone()
	// OpenConnect owns trust and pin verification; retain it after the browser handshake.
	config.VerifyConnection = nil
	browser := req.C().SetProxy(nil).SetDial(options.DialContext).ImpersonateChrome().SetTLSClientConfig(config)
	native := browser.GetTransport()
	handshake := native.TLSHandshakeContext
	native.SetTLSHandshake(func(ctx context.Context, address string, plain net.Conn) (net.Conn, *tls.ConnectionState, error) {
		conn, state, err := handshake(ctx, address, plain)
		if err != nil {
			return nil, nil, err
		}
		if client.tlsConfig.VerifyConnection != nil {
			if err = client.tlsConfig.VerifyConnection(*state); err != nil {
				conn.Close()
				return nil, nil, err
			}
		}
		return conn, state, nil
	})
	client.native = native
	return client, nil
}
func (f *Client) dialTLS(ctx context.Context, address string) (net.Conn, *tls.ConnectionState, error) {
	plain, err := f.options.DialContext(ctx, "tcp", address)
	if err != nil {
		return nil, nil, err
	}
	conn, state, err := f.native.TLSHandshakeContext(ctx, address, plain)
	if err != nil {
		plain.Close()
		return nil, nil, err
	}
	if err = ctx.Err(); err != nil {
		conn.Close()
		return nil, nil, err
	}
	return conn, state, nil
}

// Authenticate uses a supplied cookie jar, or performs one password login.
// The caller owns the result and must close it after its sessions settle.
func (f *Client) Authenticate(ctx context.Context, directJar http.CookieJar) (*Authentication, error) {
	nativeJar, err := cookiejar.New(nil)
	var jar http.CookieJar = nativeJar
	if err != nil {
		return nil, err
	}
	if directJar != nil {
		jar = directJar
	}
	state := &Authentication{frontend: f, jar: jar, http: &http.Client{Transport: f.native, Jar: jar, Timeout: 15 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
	if directJar != nil {
		return state, nil
	}
	if f.options.Username == "" || f.options.Password == "" {
		return nil, E.Extend(ErrAuthenticationFailed, "H3C username/password required")
	}
	path := "/client_getinfo.cgi"
	if f.options.AuthGroup != "" {
		path += "?" + url.Values{"domain": {f.options.AuthGroup}}.Encode()
	}
	r, err := state.request(ctx, http.MethodGet, path, nil)
	if err != nil {
		return nil, err
	}
	var capabilities struct {
		Auth struct {
			Password string `xml:"supportPassword"`
			Captcha  string `xml:"supportvldimg"`
		} `xml:"gatewayinfo>auth"`
	}
	err = xml.NewDecoder(io.LimitReader(r.Body, 65536)).Decode(&capabilities)
	r.Body.Close()
	if err != nil || r.StatusCode != 200 || strings.TrimSpace(capabilities.Auth.Password) != "true" || strings.TrimSpace(capabilities.Auth.Captcha) == "true" {
		return nil, E.Extend(ErrProtocolNotSupported, "H3C password capability or verification challenge unsupported")
	}
	data := struct {
		XMLName  xml.Name `xml:"data"`
		Username string   `xml:"username"`
		Password string   `xml:"password"`
		Code     string   `xml:"vldCode"`
		Language string   `xml:"language"`
		OS       string   `xml:"OS"`
	}{Username: f.options.Username, Password: f.options.Password, Language: "EN", OS: "Linux"}
	body, err := xml.Marshal(data)
	if err != nil {
		return nil, err
	}
	r, err = state.request(ctx, http.MethodPost, "/_xml/login.cgi", url.Values{"request": {string(body)}})
	if err != nil {
		return nil, err
	}
	var result struct {
		Result string `xml:"result"`
	}
	err = xml.NewDecoder(io.LimitReader(r.Body, 65536)).Decode(&result)
	r.Body.Close()
	if err != nil || r.StatusCode != 200 || !strings.EqualFold(strings.TrimSpace(result.Result), "success") {
		return nil, E.Extend(ErrAuthenticationFailed, "H3C login rejected; no automatic password retry")
	}
	return state, nil
}
func (s *Authentication) request(ctx context.Context, method, path string, form url.Values) (*http.Response, error) {
	u := *s.frontend.serverURL
	relative, err := url.Parse(path)
	if err != nil || relative.IsAbs() || relative.Host != "" {
		return nil, E.Extend(ErrProtocolNotSupported, "invalid H3C control path")
	}
	u.Path = relative.Path
	u.RawPath = ""
	u.RawQuery = relative.RawQuery
	u.Fragment = ""
	var body io.Reader
	if form != nil {
		body = strings.NewReader(form.Encode())
	}
	r, err := http.NewRequestWithContext(ctx, method, u.String(), body)
	if err != nil {
		return nil, err
	}
	agent := s.frontend.options.UserAgent
	if agent == "" {
		agent = UserAgent
	}
	r.Header.Set("User-Agent", agent)
	if form != nil {
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	return s.http.Do(r)
}
func (s *Authentication) Close() error {
	s.once.Do(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		r, err := s.request(ctx, http.MethodGet, "/_xml/logout.cgi", nil)
		if err == nil {
			r.Body.Close()
		} else {
			s.closeErr = err
		}
		s.frontend.native.CloseIdleConnections()
	})
	return s.closeErr
}

// CloseIdleConnections releases cached control connections after a failed login.
func (f *Client) CloseIdleConnections() { f.native.CloseIdleConnections() }
