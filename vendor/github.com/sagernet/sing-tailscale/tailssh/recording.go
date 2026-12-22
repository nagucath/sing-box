package tailssh

import (
	"cmp"
	"context"
	"io"
	"strings"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-tailscale/control"
	"github.com/sagernet/sing-tailscale/key"
	E "github.com/sagernet/sing/common/exceptions"
)

const reportTimeout = 30 * time.Second

type RecordingRequest struct {
	Width     int
	Height    int
	Term      string
	Command   string
	Subsystem string
	Terminate func(cause error)
}

type Recording struct {
	upload       *upload
	failOpen     bool
	metadataOnly bool
	closed       atomic.Bool
	failed       atomic.Bool
}

func (a *Authorization[U]) StartRecording(ctx context.Context, request RecordingRequest) (*Recording, error) {
	recorders, onFailure := a.decision.recording(a.Action)
	if len(recorders) == 0 {
		return nil, nil
	}
	server := a.conn.server
	network := server.client.Snapshot().Network
	if network == nil || network.Self.Key.IsZero() {
		return nil, E.New("ssh server is unavailable: no node key")
	}
	nodeKey := network.Self.Key
	header := recordingHeader{
		Width:        request.Width,
		Height:       request.Height,
		Command:      cmp.Or(request.Subsystem, request.Command),
		Env:          map[string]string{"TERM": cmp.Or(request.Term, "xterm-256color")},
		SSHUser:      a.SSHUser,
		LocalUser:    a.decision.localUser,
		SrcNode:      strings.TrimSuffix(a.Peer.Name, "."),
		SrcNodeID:    a.Peer.StableID,
		SrcNodeTags:  a.Peer.Tags,
		ConnectionID: a.ConnectionID,
	}
	if len(a.Peer.Tags) == 0 {
		header.SrcNodeUser = a.Profile.LoginName
		header.SrcNodeUserID = a.Peer.User
	}
	upload, attempts, err := startUpload(server.ctx, server.client.PeerDialer(), recorders)
	if err != nil {
		if onFailure != nil && onFailure.RejectSessionWithMessage != "" {
			server.logger.ErrorContext(ctx, "recording: rejecting session: ", err)
			go server.report(a.event(nodeKey, control.SSHSessionRecordingRejected, attempts), onFailure)
			return nil, &TerminationError{Message: onFailure.RejectSessionWithMessage}
		}
		server.logger.WarnContext(ctx, "recording: continuing without recording: ", err)
		go server.report(a.event(nodeKey, control.SSHSessionRecordingFailed, attempts), onFailure)
		return nil, nil
	}
	header.Version = 2
	header.Timestamp = upload.start.Unix()
	err = upload.encoder.Encode(header)
	if err != nil {
		upload.close()
		return nil, E.Cause(err, "write recording header")
	}
	recording := &Recording{
		upload:       upload,
		failOpen:     onFailure == nil || onFailure.TerminateSessionWithMessage == "",
		metadataOnly: request.Subsystem != "",
	}
	go func() {
		uploadErr := <-upload.done
		if uploadErr == nil {
			if recording.closed.Load() || ctx.Err() != nil {
				server.logger.DebugContext(ctx, "recording: finished uploading recording")
				return
			}
			uploadErr = E.New("recording upload ended before the SSH session")
		}
		attempts[len(attempts)-1].FailureMessage = uploadErr.Error()
		if !recording.failOpen {
			server.logger.ErrorContext(ctx, "recording: terminating session: ", uploadErr)
			request.Terminate(&TerminationError{Message: onFailure.TerminateSessionWithMessage})
			server.report(a.event(nodeKey, control.SSHSessionRecordingTerminated, attempts), onFailure)
			return
		}
		server.logger.WarnContext(ctx, "recording: continuing without recording: ", uploadErr)
		server.report(a.event(nodeKey, control.SSHSessionRecordingFailed, attempts), onFailure)
	}()
	return recording, nil
}

func (a *Authorization[U]) event(nodeKey key.NodePublic, eventType control.SSHEventType, attempts []control.SSHRecordingAttempt) control.SSHEvent {
	return control.SSHEvent{
		EventType:         eventType,
		ConnectionID:      a.ConnectionID,
		NodeKey:           nodeKey,
		SrcNode:           a.Peer.ID,
		SSHUser:           a.SSHUser,
		LocalUser:         a.decision.localUser,
		RecordingAttempts: attempts,
	}
}

func (r *Recording) Writer(target io.Writer) io.Writer {
	if r == nil || r.metadataOnly {
		return target
	}
	return &recordingWriter{recording: r, target: target}
}

func (r *Recording) Close() error {
	if r == nil {
		return nil
	}
	r.closed.Store(true)
	return r.upload.close()
}

type recordingWriter struct {
	recording *Recording
	target    io.Writer
}

func (w *recordingWriter) Write(p []byte) (int, error) {
	if !w.recording.failed.Load() {
		err := w.recording.upload.write(p)
		if err != nil {
			if !w.recording.failOpen {
				return 0, err
			}
			w.recording.failed.Store(true)
		}
	}
	return w.target.Write(p)
}
