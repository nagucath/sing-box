package derp

import (
	"encoding/json"
	"io"
	"net/http"
	"net/netip"
)

const homePage = `<h1>DERP</h1>
<p>
  This is a <a href="https://tailscale.com/">Tailscale</a> DERP server.
</p>

<p>
  It provides STUN, interactive connectivity establishment, and relaying of end-to-end encrypted traffic
  for Tailscale clients.
</p>

<p>
  Documentation:
</p>

<ul>

<li><a href="https://tailscale.com/kb/1232/derp-servers">About DERP</a></li>
<li><a href="https://pkg.go.dev/tailscale.com/derp">Protocol & Go docs</a></li>
<li><a href="https://github.com/tailscale/tailscale/tree/main/cmd/derper#derp">How to run a DERP server</a></li>

</body>
</html>
`

func withBrowserHeaders(handler http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Strict-Transport-Security", "max-age=63072000; includeSubDomains")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'; form-action 'self'; base-uri 'self'; block-all-mixed-content; object-src 'none'")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		handler(w, r)
	}
}

func serveRobots(w http.ResponseWriter, _ *http.Request) {
	io.WriteString(w, "User-agent: *\nDisallow: /\n")
}

func (s *Server) serveHome(w http.ResponseWriter, r *http.Request) {
	switch s.options.Home {
	case "":
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		io.WriteString(w, homePage)
	case "blank":
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
	default:
		http.Redirect(w, r, s.options.Home, http.StatusFound)
	}
}

func (s *Server) serveBootstrapDNS(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Connection", "close")
	domain := r.URL.Query().Get("q")
	if domain == "" || s.options.Lookup == nil {
		io.WriteString(w, "{}")
		return
	}
	addresses, err := s.options.Lookup(r.Context(), domain)
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	json.NewEncoder(w).Encode(map[string][]netip.Addr{domain: addresses})
}
