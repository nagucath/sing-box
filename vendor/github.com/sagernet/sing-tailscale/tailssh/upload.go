package tailssh

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/netip"
	"sync"
	"time"

	"github.com/sagernet/sing-tailscale/control"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

const (
	uploadStartTimeout  = 30 * time.Second
	recorderDialTimeout = 5 * time.Second
	recorderAckTimeout  = 30 * time.Second
)

type recordingHeader struct {
	Version       int               `json:"version"`
	Width         int               `json:"width"`
	Height        int               `json:"height"`
	Timestamp     int64             `json:"timestamp"`
	Command       string            `json:"command,omitempty"`
	Env           map[string]string `json:"env"`
	SSHUser       string            `json:"sshUser"`
	LocalUser     string            `json:"localUser"`
	SrcNode       string            `json:"srcNode"`
	SrcNodeID     string            `json:"srcNodeID"`
	SrcNodeTags   []string          `json:"srcNodeTags,omitempty"`
	SrcNodeUser   string            `json:"srcNodeUser,omitempty"`
	SrcNodeUserID int64             `json:"srcNodeUserID,omitempty"`
	ConnectionID  string            `json:"connectionID"`
}

type upload struct {
	done    <-chan error
	start   time.Time
	pipe    *io.PipeWriter
	access  sync.Mutex
	encoder *json.Encoder
}

func startUpload(ctx context.Context, dialer N.Dialer, recorders []netip.AddrPort) (*upload, []control.SSHRecordingAttempt, error) {
	deadline := time.Now().Add(uploadStartTimeout)
	attempts := make([]control.SSHRecordingAttempt, 0, len(recorders))
	var failures []error
	for _, recorder := range recorders {
		attempts = append(attempts, control.SSHRecordingAttempt{Recorder: recorder})
		upload, err := connectRecorder(ctx, dialer, recorder, deadline)
		if err == nil {
			upload.start = time.Now()
			return upload, attempts, nil
		}
		attempts[len(attempts)-1].FailureMessage = err.Error()
		failures = append(failures, E.Cause(err, "recorder ", recorder))
		if ctx.Err() != nil || time.Now().After(deadline) {
			break
		}
	}
	return nil, attempts, E.Errors(failures...)
}

func (u *upload) write(output []byte) error {
	u.access.Lock()
	defer u.access.Unlock()
	return u.encoder.Encode([3]any{time.Since(u.start).Seconds(), "o", string(output)})
}

func (u *upload) close() error {
	return u.pipe.Close()
}

func connectRecorder(ctx context.Context, dialer N.Dialer, address netip.AddrPort, deadline time.Time) (*upload, error) {
	ctx, cancel := context.WithCancelCause(ctx)
	timer := time.AfterFunc(time.Until(deadline), func() { cancel(context.DeadlineExceeded) })
	defer timer.Stop()

	dial := func(ctx context.Context, _, _ string) (net.Conn, error) {
		ctx, cancel := context.WithTimeout(ctx, recorderDialTimeout)
		defer cancel()
		return dialer.DialContext(ctx, N.NetworkTCP, M.SocksaddrFromNetIP(address))
	}
	var protocols http.Protocols
	protocols.SetUnencryptedHTTP2(true)
	transport := &http.Transport{DialContext: dial, Protocols: &protocols}
	baseURL := "http://" + address.String()
	path := "/v2/record"
	probeCtx, cancelProbe := context.WithTimeout(ctx, recorderDialTimeout)
	probe, err := http.NewRequestWithContext(probeCtx, http.MethodHead, baseURL+path, nil)
	if err != nil {
		cancelProbe()
		cancel(err)
		return nil, err
	}
	response, err := transport.RoundTrip(probe)
	cancelProbe()
	v2 := err == nil && response.StatusCode == http.StatusOK && response.ProtoMajor == 2
	if err == nil {
		response.Body.Close()
	}
	if !v2 {
		transport.CloseIdleConnections()
		transport = &http.Transport{
			DialContext:           dial,
			ExpectContinueTimeout: recorderAckTimeout,
			ResponseHeaderTimeout: recorderAckTimeout,
		}
		path = "/record"
	}

	reader, writer := io.Pipe()
	ready := make(chan struct{}, 1)
	done := make(chan error, 1)
	if !v2 {
		ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
			Got100Continue: func() { ready <- struct{}{} },
		})
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, baseURL+path, reader)
	if err != nil {
		transport.CloseIdleConnections()
		cancel(err)
		return nil, err
	}
	if !v2 {
		request.Header.Set("Expect", "100-continue")
	}
	go func() {
		defer transport.CloseIdleConnections()
		stop := context.AfterFunc(ctx, func() {
			reader.CloseWithError(context.Cause(ctx))
		})
		response, err := transport.RoundTrip(request)
		if err == nil {
			switch {
			case response.StatusCode != http.StatusOK:
				err = E.New("recorder returned ", response.Status)
			case v2:
				ready <- struct{}{}
				err = readAcknowledgments(response.Body, cancel)
			}
		}
		stop()
		if cause := context.Cause(ctx); cause != nil {
			err = cause
		}
		reader.CloseWithError(err)
		if response != nil {
			response.Body.Close()
		}
		cancel(nil)
		done <- err
	}()
	select {
	case <-ready:
		return &upload{done: done, pipe: writer, encoder: json.NewEncoder(writer)}, nil
	case err = <-done:
		if err == nil {
			err = io.ErrUnexpectedEOF
		}
		return nil, err
	}
}

func readAcknowledgments(body io.Reader, cancel context.CancelCauseFunc) error {
	timer := time.AfterFunc(recorderAckTimeout, func() {
		cancel(E.New("recorder acknowledgment timeout"))
	})
	defer timer.Stop()
	decoder := json.NewDecoder(body)
	for {
		var frame struct {
			Ack   int64  `json:"ack"`
			Error string `json:"error"`
		}
		err := decoder.Decode(&frame)
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		if frame.Error != "" {
			return E.New("recorder: ", frame.Error)
		}
		timer.Reset(recorderAckTimeout)
	}
}
