package udp

import (
	"net"
	"net/netip"
	"sync"

	"github.com/sagernet/sing-wireguard"
	"github.com/sagernet/sing/common/buf"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
)

type endpoint struct {
	transport *Transport
	address   M.Socksaddr
	reserved  [3]byte
	batch     packetBatch

	access     sync.Mutex
	generation uint64
	roaming    M.Socksaddr
	local      packetInfo
	initiated  bool
	lookup     func() ([]netip.Addr, error)
}

type source struct {
	binding  *binding
	socket   *Socket
	address  M.Socksaddr
	local    packetInfo
	reserved [3]byte
}

func (s *source) Identity() []byte {
	identity, _ := netip.AddrPortFrom(s.address.Addr.WithZone(""), s.address.Port).MarshalBinary()
	return identity
}

func (s *source) Reply(packet *buf.Buffer) error {
	copy(packet.Bytes()[1:4], s.reserved[:])
	size := packet.Len()
	err := s.socket.batch.write(s.socket, []*buf.Buffer{packet}, s.address, s.local)
	if err == nil && s.binding.options.OnActivity != nil {
		s.binding.options.OnActivity(false, size, int64(size))
	}
	return err
}

func (e *endpoint) Authenticated(remote wireguard.Source) {
	s := remote.(*source)
	e.access.Lock()
	defer e.access.Unlock()
	if e.transport.current.Load() != s.binding {
		return
	}
	if e.roaming != s.address {
		if e.roaming.IsValid() {
			e.transport.options.Logger.Trace("WireGuard peer endpoint changed from ", e.roaming, " to ", s.address)
		} else if e.address != s.address {
			e.transport.options.Logger.Trace("learned WireGuard peer endpoint ", s.address)
		}
	}
	e.generation = s.binding.generation
	e.roaming = s.address
	e.local = s.local
	e.initiated = false
	e.lookup = nil
}

func (e *endpoint) Send(packets []*buf.Buffer) error {
	return e.send(packets, false)
}

func (e *endpoint) SendInitiation(packet *buf.Buffer) error {
	return e.send([]*buf.Buffer{packet}, true)
}

func (e *endpoint) send(packets []*buf.Buffer, initiation bool) error {
	e.access.Lock()
	b := e.transport.current.Load()
	if b == nil {
		e.access.Unlock()
		buf.ReleaseMulti(packets)
		return net.ErrClosed
	}
	if e.generation != b.generation || initiation && e.initiated {
		if e.address.IsValid() {
			e.roaming = M.Socksaddr{}
		}
		e.local = packetInfo{}
		e.lookup = nil
		e.generation = b.generation
	}
	if initiation {
		e.initiated = true
	}
	destination, local := e.roaming, e.local
	if !destination.IsValid() {
		destination = e.address
	}
	if destination.IsDomain() && (initiation || e.lookup == nil) {
		ctx := b.ctx
		e.lookup = sync.OnceValues(func() ([]netip.Addr, error) {
			return e.transport.options.Lookup(ctx, destination.Fqdn)
		})
	}
	lookup := e.lookup
	e.access.Unlock()
	if !destination.IsValid() {
		buf.ReleaseMulti(packets)
		return E.New("no WireGuard endpoint")
	}
	if e.reserved != [3]byte{} {
		for _, packet := range packets {
			copy(packet.Bytes()[1:4], e.reserved[:])
		}
	}
	if !destination.IsDomain() {
		return b.send(&e.batch, packets, destination, local)
	}
	addresses, err := lookup()
	if err != nil {
		buf.ReleaseMulti(packets)
		return E.Cause(err, "resolve peer ", destination.Fqdn)
	}
	if len(addresses) == 0 {
		buf.ReleaseMulti(packets)
		return E.New("no address for peer ", destination.Fqdn)
	}
	if !initiation {
		return b.send(&e.batch, packets, M.SocksaddrFrom(addresses[0].Unmap(), destination.Port), packetInfo{})
	}
	var sent bool
	for _, address := range addresses[:len(addresses)-1] {
		err = b.send(&e.batch, []*buf.Buffer{packets[0].ToOwned()}, M.SocksaddrFrom(address.Unmap(), destination.Port), packetInfo{})
		sent = sent || err == nil
	}
	err = b.send(&e.batch, packets, M.SocksaddrFrom(addresses[len(addresses)-1].Unmap(), destination.Port), packetInfo{})
	if sent {
		return nil
	}
	return err
}
