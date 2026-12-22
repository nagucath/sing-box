package ppp

import (
	"bytes"
	"encoding/binary"
	"slices"
	"time"

	"github.com/sagernet/sing-sstp/internal/auth"
	"github.com/sagernet/sing-tun/gtcpip/header"
	E "github.com/sagernet/sing/common/exceptions"
)

const (
	restartInterval = 3 * time.Second
	maxConfigure    = 10
)

type negotiator interface {
	request() []byte
	check(options []option) (byte, []byte, error)
	adjust(code byte, options []option) error
}

type controlState byte

const (
	stopped controlState = iota
	waiting
	requestSent
	ackReceived
	ackSent
	opened
	closing
)

type controlProtocol struct {
	protocol    uint16
	options     negotiator
	state       controlState
	id          byte
	requestID   byte
	requestData []byte
	peerID      byte
	peerData    []byte
	attempts    int
	deadline    time.Time
}

func (c *controlProtocol) nextID() byte {
	c.id++
	return c.id
}

func (c *controlProtocol) opened() bool {
	return c.state == opened
}

func (l *Link) request(c *controlProtocol) error {
	if c.attempts >= maxConfigure {
		return l.stop(c, E.New("PPP configuration did not converge"))
	}
	if c.state != ackSent {
		c.state = requestSent
	}
	c.requestID = c.nextID()
	c.requestData = c.options.request()
	c.attempts++
	c.deadline = time.Now().Add(restartInterval)
	return l.sendControl(c.protocol, configureRequest, c.requestID, c.requestData)
}

func (l *Link) stop(c *controlProtocol, cause error) error {
	c.state = stopped
	c.deadline = time.Time{}
	c.attempts = 0
	switch c.protocol {
	case LCP:
		return E.Cause(cause, "LCP")
	case CCP:
		l.mppe.close()
	case IPCP, IPv6CP:
		if l.ipcp.state == stopped && l.ipv6cp.state == stopped {
			return E.Cause(cause, "no usable PPP network protocol")
		}
	}
	return nil
}

func (l *Link) open(c *controlProtocol) error {
	c.state = opened
	c.deadline = time.Time{}
	c.attempts = 0
	switch c.protocol {
	case LCP:
		return l.startAuthentication()
	case CCP:
		l.mppe.open()
		if l.MPPE() != nil && l.lcpOptions.mtu()-MPPEOverhead < header.IPv6MinimumMTU && l.ipv6cp.options != nil {
			err := l.sendControl(IPv6CP, terminateRequest, l.ipv6cp.nextID(), nil)
			if err != nil {
				return err
			}
			l.ipv6cp.options = nil
			return l.stop(&l.ipv6cp, E.New("MPPE MTU too small for IPv6"))
		}
	case IPCP:
		if l.ipcpOptions.local.IsUnspecified() {
			return l.stop(c, E.New("peer did not assign an IPv4 address"))
		}
	case IPv6CP:
		if l.ipv6cpOptions.local == (interfaceID{}) {
			l.ipv6cpOptions.local = randomInterfaceID()
			c.state = ackSent
			return l.request(c)
		}
	}
	return nil
}

func (l *Link) handleControl(c *controlProtocol, packet []byte) error {
	if len(packet) < 4 {
		return nil
	}
	length := int(binary.BigEndian.Uint16(packet[2:]))
	if length < 4 || length > len(packet) {
		return nil
	}
	code, id, data := packet[0], packet[1], packet[4:length]
	switch code {
	case configureRequest:
		if c.state == closing {
			return nil
		}
		if c.opened() && (c.peerID == id || c.protocol == LCP) && bytes.Equal(data, c.peerData) {
			return l.sendControl(c.protocol, configureAck, id, data)
		}
		options, ok := parseOptions(data)
		if !ok {
			return nil
		}
		if c.opened() || c.state == stopped || c.state == waiting {
			switch c.protocol {
			case LCP:
				if l.result != nil {
					return E.New("peer restarted LCP after SSTP authentication")
				}
				if err := l.Close(); err != nil {
					return err
				}
			case CCP:
				l.mppe.close()
				l.mppe.prepare(options, false)
			}
			err := l.request(c)
			if err != nil {
				return err
			}
		}
		reply, value, err := c.options.check(options)
		if err != nil {
			return l.stop(c, err)
		}
		if reply == configureAck {
			value = data
			c.peerID = id
			c.peerData = slices.Clone(data)
		}
		err = l.sendControl(c.protocol, reply, id, value)
		if err != nil {
			return err
		}
		if reply == configureAck {
			if c.state == ackReceived {
				return l.open(c)
			}
			c.state = ackSent
		} else if c.state == ackSent {
			c.state = requestSent
		}
		return nil
	case configureAck, configureNak, configureReject:
		if id != c.requestID || (c.state != requestSent && c.state != ackSent) {
			return nil
		}
		if code == configureAck {
			if !bytes.Equal(c.requestData, data) {
				return nil
			}
			if c.state == ackSent {
				return l.open(c)
			}
			c.state = ackReceived
			return nil
		}
		options, ok := parseOptions(data)
		if !ok {
			return nil
		}
		if code == configureReject && !matchesRequest(c.requestData, options) {
			return nil
		}
		err := c.options.adjust(code, options)
		if err != nil {
			return l.stop(c, err)
		}
		return l.request(c)
	case terminateRequest:
		err := l.sendControl(c.protocol, terminateAck, id, nil)
		if err != nil {
			return err
		}
		if c.protocol == LCP {
			return ErrTerminated
		}
		return l.stop(c, ErrTerminated)
	case terminateAck:
		switch c.state {
		case closing:
			return ErrTerminated
		case requestSent, ackReceived:
			if c.protocol == CCP {
				return l.stop(c, E.New("peer declined CCP"))
			}
			// pppd sends Terminate-Ack for early NCP requests while waiting for MPPE.
			c.state = waiting
		}
		return nil
	case codeReject:
		if len(data) > 0 && data[0] >= configureRequest && data[0] <= codeReject {
			return l.stop(c, E.New("peer rejected PPP control code ", data[0]))
		}
		return nil
	}
	switch c.protocol {
	case LCP:
		switch code {
		case protocolReject:
			if len(data) < 2 || !c.opened() {
				return nil
			}
			return l.handleProtocolReject(binary.BigEndian.Uint16(data))
		case echoRequest:
			if !c.opened() {
				return nil
			}
			magic := l.lcpOptions.magic
			value := magic[:]
			if len(data) > 4 {
				value = append(value, data[4:min(len(data), l.maxReplySize())]...)
			}
			return l.sendControl(LCP, echoReply, id, value)
		case echoReply, discardRequest, identification, timeRemaining:
			return nil
		}
	case CCP:
		if code == resetRequest || code == resetAck {
			return l.handleReset(code, id)
		}
	}
	return l.sendControl(c.protocol, codeReject, c.nextID(), packet[:min(length, l.maxReplySize())])
}

func matchesRequest(request []byte, rejected []option) bool {
	for _, opt := range rejected {
		for len(request) > 0 && !bytes.HasPrefix(request, opt.raw) {
			request = request[request[1]:]
		}
		if len(request) == 0 {
			return false
		}
		request = request[len(opt.raw):]
	}
	return true
}

func (l *Link) handleProtocolReject(protocol uint16) error {
	switch protocol {
	case LCP:
		return E.New("peer rejected LCP")
	case PAP, CHAP, EAP:
		if protocol == l.authProtocol {
			return E.Extend(auth.ErrAuthenticationFailed, "peer rejected authentication protocol")
		}
	case IPCP, IPv4:
		return l.stop(&l.ipcp, E.New("peer rejected IPCP"))
	case IPv6CP, IPv6:
		return l.stop(&l.ipv6cp, E.New("peer rejected IPv6CP"))
	case CCP, Compressed:
		return l.stop(&l.ccp, E.New("peer rejected CCP"))
	}
	return nil
}
