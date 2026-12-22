package transport

import (
	"cmp"
	"context"
	"net/netip"
	"time"

	"github.com/sagernet/sing-tailscale/key"
	"github.com/sagernet/sing-tailscale/stun"
	"github.com/sagernet/sing-wireguard"
	"github.com/sagernet/sing-wireguard/udp"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

const maxDiscoProbeSize = 9000

type sockets [2]*udp.Socket

func (env Environment) listenPair(ctx context.Context, configured, previous uint16, mtu, headroom int) (sockets, error) {
	options := N.ReadWaitOptions{MTU: mtu + 1, FrontHeadroom: headroom}
	if env.UDPDetour != nil {
		var pair sockets
		for i, address := range []netip.Addr{netip.IPv4Unspecified(), netip.IPv6Unspecified()} {
			conn, err := env.UDPDetour.ListenPacket(ctx, M.SocksaddrFrom(address, 0))
			if err != nil {
				pair.close()
				return sockets{}, err
			}
			pair[i] = udp.NewDetourSocket(conn, options)
		}
		return pair, nil
	}
	if configured == 0 && previous != 0 {
		pair, err := udp.ListenPair(ctx, env.UDPListener, env.Logger, previous, options, false)
		if err == nil {
			return pair, nil
		}
		env.Logger.Debug(E.Cause(err, "reuse UDP port ", previous))
	}
	return udp.ListenPair(ctx, env.UDPListener, env.Logger, configured, options, true)
}

func (s sockets) port() uint16 {
	return cmp.Or(s[0].LocalPort(), s[1].LocalPort())
}

func (s sockets) forAddr(addr netip.Addr) *udp.Socket {
	if addr.Is6() {
		return s[1]
	}
	return s[0]
}

func (s sockets) endpoints(addresses []netip.Addr) []netip.AddrPort {
	var endpoints []netip.AddrPort
	for _, ip := range addresses {
		if port := s.forAddr(ip).LocalPort(); port != 0 {
			endpoints = append(endpoints, netip.AddrPortFrom(ip, port))
		}
	}
	return endpoints
}

func (s *sockets) send(packets []*buf.Buffer, addresses ...netip.AddrPort) error {
	if len(addresses) == 0 {
		buf.ReleaseMulti(packets)
		return E.New("no WireGuard endpoint")
	}
	var lastErr error
	var sent bool
	for i, address := range addresses {
		batch := packets
		if i+1 < len(addresses) {
			batch = common.Map(packets, (*buf.Buffer).ToOwned)
		}
		lastErr = s.forAddr(address.Addr()).WritePackets(batch, M.SocksaddrFromNetIP(address))
		sent = sent || lastErr == nil
	}
	if sent {
		return nil
	}
	return lastErr
}

func (s sockets) close() {
	for _, socket := range s {
		if socket != nil {
			socket.Close()
		}
	}
}

func (t *Transport) receiveDERP(region int, node key.NodePublic, buffer *buf.Buffer) {
	packet := buffer.Bytes()
	remote := path{region: region}
	if isDisco(packet) {
		t.receiveDisco(remote, node, packet)
		buffer.Release()
		return
	}
	if t.onDERP != nil && t.onDERP(region, node, packet) {
		buffer.Release()
		return
	}
	t.receive([]wireguard.Datagram{{
		Source: &derpSource{client: t.derp, region: region, node: node},
		Buffer: buffer,
	}})
}

func (t *Transport) readUDP(active *binding, socket *udp.Socket, mtu int) {
	ctx := active.ctx
	batch := make([]wireguard.Datagram, 0, bufio.DefaultPacketReadBatchSize)
	var remote *udpSource
	for {
		packets, sources, err := socket.ReadPackets()
		if err != nil {
			if N.IsPacketTooBig(err) {
				continue
			}
			if ctx.Err() != nil || socket.Closed() {
				return
			}
			t.env.Logger.Debug(E.Cause(err, "read peer traffic"))
			var delay time.Duration
			if t.env.UDPDetour != nil {
				delay = detourRetryInterval - time.Since(active.created)
			}
			t.rebindAfter(ctx, delay)
			return
		}
		for i, packet := range packets {
			if packet.Len() > mtu {
				packet.Release()
				continue
			}
			path, ok := t.receiveUDP(sources[i].Unwrap().AddrPort(), packet)
			if !ok {
				packet.Release()
				continue
			}
			if remote == nil || remote.path != path {
				remote = &udpSource{binding: active, path: path}
			}
			batch = append(batch, wireguard.Datagram{Source: remote, Buffer: packet})
		}
		if len(batch) != 0 {
			t.receive(batch)
			clear(batch)
			batch = batch[:0]
		}
	}
}

func (t *Transport) receiveUDP(address netip.AddrPort, buffer *buf.Buffer) (path, bool) {
	packet := buffer.Bytes()
	if stun.Is(packet) {
		t.network.stun.receive(address, packet)
		return path{}, false
	}
	source := path{address: address}
	if len(packet) > 0 && packet[0] == 0 {
		header, ok := parseGeneve(packet)
		if !ok {
			return path{}, false
		}
		source.vni = header.vni
		buffer.Advance(geneveSize)
		packet = buffer.Bytes()
		if header.control {
			t.receiveRelayControl(source, packet)
			return path{}, false
		}
	}
	if isDisco(packet) {
		t.receiveDisco(source, key.NodePublic{}, packet)
		return path{}, false
	}
	return source, true
}
