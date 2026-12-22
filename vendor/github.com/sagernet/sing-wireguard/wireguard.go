package wireguard

import (
	"io"
	"net/netip"
	"time"

	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/logger"
)

const (
	HeaderSize = 16
	Tailroom   = 16 + 15
)

type Endpoint interface {
	Send(packets []*buf.Buffer) error
	SendInitiation(packet *buf.Buffer) error
	Authenticated(source Source)
}

type Source interface {
	Identity() []byte
	Reply(packet *buf.Buffer) error
}

type Datagram struct {
	Source Source
	Buffer *buf.Buffer
}

type Verdict uint8

const (
	Send Verdict = iota
	Unmatched
	Drop
)

type Options[T any] struct {
	Logger        logger.Logger
	PrivateKey    [32]byte
	MTU           int
	Workers       int
	FrontHeadroom int
	RearHeadroom  int

	WriteInbound     func(peer *Peer[T], packets []*buf.Buffer) error
	PrepareOutbound  func(peer *Peer[T], packet *buf.Buffer) Verdict
	NewOutboundQueue func(write func(packets []*buf.Buffer)) io.Closer
	NewPeer          func(peer *Peer[T]) T
	ClosePeer        func(state T)
}

type PeerOptions struct {
	PublicKey           [32]byte
	PreSharedKey        [32]byte
	AllowedIPs          []netip.Prefix
	Endpoint            Endpoint
	PersistentKeepalive time.Duration
	Hybrid              bool
	OnSession           func() *buf.Buffer
}
