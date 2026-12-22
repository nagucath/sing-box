package wire

import (
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/textproto"
	"net/url"
	"strings"
	"time"

	"github.com/sagernet/sing/common"
	E "github.com/sagernet/sing/common/exceptions"

	"github.com/gofrs/uuid/v5"
)

const (
	duplexMethod  = "SSTP_DUPLEX_POST"
	duplexPath    = "/sra_{BA195980-CD49-458b-9E23-C84EE0ADCD75}/"
	contentLength = "Content-Length: 18446744073709551615\r\n"
)

func ClientHandshake(conn net.Conn, host string) (*Conn, error) {
	if address, err := netip.ParseAddr(host); err == nil && address.Is6() {
		host = "[" + host + "]"
	}
	correlationID := common.Must1(uuid.NewV4())
	_, err := io.WriteString(conn, duplexMethod+" "+duplexPath+" HTTP/1.1\r\n"+
		contentLength+"Host: "+host+"\r\nSSTPCORRELATIONID: {"+correlationID.String()+"}\r\n\r\n")
	if err != nil {
		return nil, E.Cause(err, "write SSTP HTTP request")
	}
	stream := newConn(conn)
	reader := textproto.NewReader(stream.reader)
	for {
		line, err := reader.ReadLine()
		if err != nil {
			return nil, E.Cause(err, "read SSTP HTTP response")
		}
		fields := strings.Fields(line)
		if len(fields) < 2 || !strings.HasPrefix(fields[0], "HTTP/1.") {
			return nil, E.New("invalid SSTP HTTP response: ", line)
		}
		_, err = reader.ReadMIMEHeader()
		if err != nil {
			return nil, E.Cause(err, "read SSTP HTTP response headers")
		}
		switch fields[1] {
		case "100":
			continue
		case "200":
			return stream, nil
		default:
			return nil, E.New("SSTP HTTP request failed: ", line)
		}
	}
}

func ServerHandshake(conn net.Conn) (*Conn, error) {
	stream := newConn(conn)
	reader := textproto.NewReader(stream.reader)
	line, err := reader.ReadLine()
	if err != nil {
		return nil, E.Cause(err, "read SSTP HTTP request")
	}
	_, err = reader.ReadMIMEHeader()
	if err != nil {
		return nil, E.Cause(err, "read SSTP HTTP request headers")
	}
	fields := strings.Fields(line)
	if len(fields) != 3 || fields[2] != "HTTP/1.1" {
		io.WriteString(conn, "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
		return nil, E.New("invalid SSTP HTTP request: ", line)
	}
	uri, err := url.ParseRequestURI(fields[1])
	if err != nil || !strings.EqualFold(uri.Path, duplexPath) || !strings.EqualFold(fields[0], duplexMethod) {
		io.WriteString(conn, "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
		return nil, E.New("unexpected SSTP HTTP request: ", line)
	}
	_, err = io.WriteString(conn, "HTTP/1.1 200 OK\r\n"+contentLength+
		"Date: "+time.Now().UTC().Format(http.TimeFormat)+"\r\n\r\n")
	if err != nil {
		return nil, E.Cause(err, "write SSTP HTTP response")
	}
	return stream, nil
}
