package ppp

import (
	"encoding/binary"
	"time"

	"github.com/sagernet/sing-sstp/internal/auth"
	E "github.com/sagernet/sing/common/exceptions"
)

type authRetry struct {
	packet   []byte
	attempts int
	deadline time.Time
}

func (l *Link) startAuthentication() error {
	l.authRetry = authRetry{}
	option := l.lcpOptions.authentication
	if option == nil {
		l.authProtocol = 0
		l.result = &auth.Result{}
		return nil
	}
	l.authProtocol = binary.BigEndian.Uint16(option)
	exchange, initial, err := l.authentication.Start(option, l.lcpOptions.transmitMRU())
	if err != nil {
		return err
	}
	l.exchange = exchange
	if initial == nil {
		return nil
	}
	l.authRetry = authRetry{packet: initial, attempts: 1, deadline: time.Now().Add(restartInterval)}
	return l.send(l.authProtocol, initial)
}

func (l *Link) handleAuthentication(payload []byte) error {
	if l.exchange == nil {
		if l.authentication.Server || l.authProtocol != CHAP || len(payload) == 0 || payload[0] != 1 {
			return nil
		}
		err := l.startAuthentication()
		if err != nil {
			return err
		}
	}
	response, result, err := l.exchange.Process(payload)
	if response != nil {
		sendErr := l.send(l.authProtocol, response)
		if sendErr != nil {
			return E.Errors(err, sendErr)
		}
		if result == nil && l.authentication.Server && response[0] == 1 {
			l.authRetry = authRetry{packet: response, attempts: 1, deadline: time.Now().Add(restartInterval)}
		}
	}
	if err != nil {
		return err
	}
	if result == nil {
		return nil
	}
	return l.finishAuthentication(result)
}

func (l *Link) finishAuthentication(result *auth.Result) error {
	if l.result == nil {
		l.result = result
	}
	return l.Close()
}
