package h3c

import "errors"

var (
	ErrAlreadyStarted       = errors.New("H3C session has already started")
	ErrClosed               = errors.New("H3C session is closed")
	ErrDataChannelNotReady  = errors.New("H3C data channel is not ready")
	ErrAuthenticationFailed = errors.New("H3C authentication failed")
	ErrProtocolNotSupported = errors.New("H3C protocol behavior is not supported")
	ErrInvalidFrame         = errors.New("H3C packet stream is invalid")
	ErrHeartbeatTimeout     = errors.New("H3C heartbeat responses timed out")
	ErrConfiguration        = errors.New("H3C tunnel configuration is invalid")
)

type terminalError struct{ err error }

func (e *terminalError) Error() string  { return e.err.Error() }
func (e *terminalError) Unwrap() error  { return e.err }
func (e *terminalError) Terminal() bool { return true }
func markTerminal(err error) error      { return &terminalError{err: err} }
