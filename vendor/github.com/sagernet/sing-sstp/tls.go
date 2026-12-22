package sstp

import (
	"context"
	"crypto/tls"
	"net"

	E "github.com/sagernet/sing/common/exceptions"
)

func (s *Server) handshake(conn net.Conn) (*tls.Conn, *tls.Config, error) {
	ctx := s.ctx
	if timeout := s.options.TLS.HandshakeTimeout(); timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, timeout)
		defer cancel()
	}
	base, err := s.options.TLS.STDConfig()
	if err != nil {
		return nil, nil, err
	}
	var negotiated *tls.Config
	config := base.Clone()
	config.GetConfigForClient = func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
		var certificate *tls.Certificate
		selected := base
		if base.GetConfigForClient != nil {
			current, err := base.GetConfigForClient(hello)
			if err != nil {
				return nil, err
			}
			if current != nil {
				selected = current
			}
		}
		if selected.GetCertificate != nil && (len(selected.Certificates) == 0 || hello.ServerName != "") {
			cert, err := selected.GetCertificate(hello)
			if err != nil {
				return nil, err
			}
			certificate = cert
		}
		if certificate == nil {
			if len(selected.Certificates) == 0 {
				return nil, E.New("missing SSTP server certificate")
			}
			certificate = &selected.Certificates[0]
			if len(selected.Certificates) > 1 {
				for i := range selected.Certificates {
					if hello.SupportsCertificate(&selected.Certificates[i]) == nil {
						certificate = &selected.Certificates[i]
						break
					}
				}
			}
		}
		current := selected.Clone()
		current.Certificates = []tls.Certificate{*certificate}
		current.GetCertificate = nil
		negotiated = current
		return current, nil
	}
	server := tls.Server(conn, config)
	err = server.HandshakeContext(ctx)
	if err != nil {
		return nil, nil, err
	}
	return server, negotiated, nil
}
