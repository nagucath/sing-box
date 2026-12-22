package taildrop

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-tailscale"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/service/filemanager"
)

var (
	extensionSuffix = regexp.MustCompile(`(\.[a-zA-Z0-9]{0,3}[a-zA-Z][a-zA-Z0-9]{0,3})*$`)
	numberSuffix    = regexp.MustCompile(` \([0-9]+\)$`)
)

type transfer struct {
	inbox      *Inbox
	file       *os.File
	interrupt  func()
	name       string
	partial    string
	senderID   string
	senderName string
	started    time.Time
	size       int64
	offset     int64
	canceled   atomic.Bool

	access     sync.Mutex
	received   int64
	lastNotify time.Time
}

func (t *transfer) Write(content []byte) (int, error) {
	if t.canceled.Load() {
		return 0, ErrCanceled
	}
	n, err := t.file.Write(content)
	if n > 0 {
		var notify bool
		t.access.Lock()
		t.received += int64(n)
		now := time.Now()
		if now.Sub(t.lastNotify) >= time.Second {
			t.lastNotify = now
			notify = true
		}
		t.access.Unlock()
		if notify {
			t.inbox.notify()
		}
	}
	return n, err
}

func (i *Inbox) serveHTTP(w http.ResponseWriter, r *http.Request) {
	caller := tailscale.CallerFromRequest(r)
	if !canReceive(caller) {
		http.Error(w, "Taildrop access denied", http.StatusForbidden)
		return
	}
	name := strings.TrimPrefix(r.URL.Path, putPath)
	var err error
	switch r.Method {
	case http.MethodGet:
		err = i.serveResume(w, caller.Node.StableID, name)
	case http.MethodPut:
		err = i.servePut(w, r, caller)
	default:
		http.Error(w, "expected method GET or PUT", http.StatusMethodNotAllowed)
	}
	if err != nil && !E.IsClosedOrCanceled(err) {
		i.logger.ErrorContext(r.Context(), err)
	}
}

func (i *Inbox) serveResume(w http.ResponseWriter, senderID string, name string) error {
	encoder := json.NewEncoder(w)
	if name == "" {
		entries, _ := i.readDirectory()
		suffix := partialName("", senderID)
		fileNames := make([]string, 0)
		for _, entry := range entries {
			if entry.Type().IsRegular() && strings.HasSuffix(entry.Name(), suffix) {
				fileNames = append(fileNames, entry.Name())
			}
		}
		return encoder.Encode(fileNames)
	}
	if err := validateFileName(name); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return nil
	}
	var file *os.File
	root, err := filemanager.OpenRoot(i.ctx, i.directory)
	if err == nil {
		file, err = root.Open(partialName(name, senderID))
		root.Close()
	}
	switch {
	case errors.Is(err, os.ErrNotExist):
		return nil
	case err != nil:
		http.Error(w, "taildrop: open partial file", http.StatusInternalServerError)
		return E.Cause(err, "taildrop: open partial file")
	}
	defer file.Close()
	block := make([]byte, blockSize)
	for {
		n, err := io.ReadFull(file, block)
		if err == io.EOF {
			return nil
		}
		if err != nil && err != io.ErrUnexpectedEOF {
			return E.Cause(err, "taildrop: read partial file")
		}
		sum := sha256.Sum256(block[:n])
		err = encoder.Encode(blockChecksum{
			Checksum:  hex.EncodeToString(sum[:]),
			Algorithm: "sha256",
			Size:      n,
		})
		if err != nil || n < blockSize {
			return err
		}
	}
}

func (i *Inbox) servePut(w http.ResponseWriter, r *http.Request, caller *tailscale.PeerAPICaller) error {
	controller := http.NewResponseController(w)
	name := strings.TrimPrefix(r.URL.Path, putPath)
	sender := caller.Node
	incoming := &transfer{
		inbox:      i,
		interrupt:  func() { controller.SetReadDeadline(time.Now()) },
		name:       name,
		partial:    partialName(name, sender.StableID),
		senderID:   sender.StableID,
		senderName: computedName(caller.Snapshot.Network.Self, sender),
		started:    time.Now(),
		size:       r.ContentLength,
	}
	if value := r.Header.Get("Range"); value != "" {
		start, hasUnit := strings.CutPrefix(value, "bytes=")
		start, openEnded := strings.CutSuffix(start, "-")
		offset, err := strconv.ParseUint(start, 10, 63)
		if !hasUnit || !openEnded || err != nil {
			http.Error(w, "invalid Range header", http.StatusBadRequest)
			return nil
		}
		incoming.offset = int64(offset)
		if incoming.size >= 0 {
			incoming.size += incoming.offset
		}
	}
	incoming.received = incoming.offset
	err := validateFileName(name)
	if err == nil {
		err = i.receive(incoming, r.Body)
	}
	if err == nil {
		_, err = io.WriteString(w, "{}\n")
		return err
	}
	status := http.StatusInternalServerError
	message := "taildrop: receive failed"
	switch {
	case errors.Is(err, errInvalidFileName):
		status = http.StatusBadRequest
		message = err.Error()
	case errors.Is(err, errFileExists):
		status = http.StatusConflict
		message = err.Error()
	case errors.Is(err, ErrCanceled):
		i.logger.DebugContext(r.Context(), "taildrop: receive ", name, ": ", err)
		status = http.StatusForbidden
		message = err.Error()
	}
	message += "\n"
	w.Header().Set("Content-Length", strconv.Itoa(len(message)))
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	if r.ProtoMajor == 1 {
		w.Header().Set("Connection", "close")
	}
	w.WriteHeader(status)
	io.WriteString(w, message)
	controller.Flush()
	controller.SetReadDeadline(time.Now().Add(3 * time.Second))
	io.Copy(io.Discard, r.Body)
	if status == http.StatusInternalServerError {
		return err
	}
	return nil
}

func (i *Inbox) receive(incoming *transfer, content io.Reader) (err error) {
	i.access.Lock()
	if i.closed {
		i.access.Unlock()
		return os.ErrClosed
	}
	if i.transfers[incoming.partial] != nil {
		i.access.Unlock()
		return errFileExists
	}
	i.transfers[incoming.partial] = incoming
	i.access.Unlock()
	i.cancelExpiry(incoming.partial)
	i.notify()
	i.onEvent(Event{
		Type:       EventReceiveStarted,
		SenderID:   incoming.senderID,
		SenderName: incoming.senderName,
		Name:       incoming.name,
	})
	var savedName string
	defer func() {
		i.access.Lock()
		delete(i.transfers, incoming.partial)
		i.access.Unlock()
		if err != nil && !errors.Is(err, ErrCanceled) {
			i.scheduleExpiry(incoming.partial, expiryDelay)
		}
		i.notify()
		i.onEvent(Event{
			Type:       EventReceiveFinished,
			SenderID:   incoming.senderID,
			SenderName: incoming.senderName,
			Name:       incoming.name,
			SavedName:  savedName,
			Err:        err,
		})
	}()
	err = filemanager.MkdirAll(i.ctx, i.directory, 0o700)
	if err != nil {
		return E.Cause(err, "taildrop: create directory")
	}
	root, err := filemanager.OpenRoot(i.ctx, i.directory)
	if err != nil {
		return E.Cause(err, "taildrop: open directory")
	}
	defer root.Close()
	size, err := incoming.writePartial(root, content)
	if incoming.canceled.Load() {
		err = root.Remove(incoming.partial)
		if err != nil && !os.IsNotExist(err) {
			return E.Cause(err, "taildrop: remove canceled file")
		}
		return ErrCanceled
	}
	if err != nil {
		return err
	}
	savedName, err = i.savePartial(root, incoming.partial, incoming.name)
	if err != nil {
		return err
	}
	i.access.Lock()
	i.senderNames[savedName] = incoming.senderName
	i.unread[savedName] = true
	i.access.Unlock()
	i.receivedCount.Add(1)
	i.logger.Info("taildrop: received ", savedName, " (", size, " bytes) from ", incoming.senderName)
	return nil
}

func (t *transfer) writePartial(root *filemanager.Root, content io.Reader) (size int64, err error) {
	file, err := root.OpenFile(t.partial, os.O_CREATE|os.O_WRONLY, 0o666)
	if err != nil {
		return 0, E.Cause(err, "taildrop: open partial file")
	}
	defer func() {
		err = E.Errors(err, file.Close())
	}()
	if t.offset > 0 {
		currentSize, err := file.Seek(0, io.SeekEnd)
		if err != nil {
			return 0, E.Cause(err, "taildrop: seek partial file")
		}
		if t.offset > currentSize {
			return 0, E.New("taildrop: offset ", t.offset, " out of range")
		}
		_, err = file.Seek(t.offset, io.SeekStart)
		if err != nil {
			return 0, E.Cause(err, "taildrop: seek partial file")
		}
	}
	err = file.Truncate(t.offset)
	if err != nil {
		return 0, E.Cause(err, "taildrop: truncate partial file")
	}
	t.file = file
	copied, err := io.Copy(t, content)
	if err != nil {
		return 0, E.Cause(err, "taildrop: receive file")
	}
	size = t.offset + copied
	if t.size >= 0 && size != t.size {
		return 0, E.New("taildrop: received ", size, " bytes, expected ", t.size)
	}
	return size, nil
}

func (i *Inbox) savePartial(root *filemanager.Root, partial string, name string) (string, error) {
	partialInfo, err := root.Stat(partial)
	if err != nil {
		return "", E.Cause(err, "taildrop: stat partial file")
	}
	savedName := name
	for range 10 {
		i.renameAccess.Lock()
		_, err = root.Stat(savedName)
		if os.IsNotExist(err) {
			err = root.Rename(partial, savedName)
			i.renameAccess.Unlock()
			if err != nil {
				return "", E.Cause(err, "taildrop: rename partial file")
			}
			return savedName, nil
		}
		i.renameAccess.Unlock()
		if err != nil {
			return "", E.Cause(err, "taildrop: stat received file")
		}
		identical, err := filesIdentical(root, partial, savedName, partialInfo.Size())
		if err != nil {
			return "", E.Cause(err, "taildrop: compare received file")
		}
		if identical {
			err = root.Remove(partial)
			if err != nil {
				return "", E.Cause(err, "taildrop: remove partial file")
			}
			return savedName, nil
		}
		savedName = nextFileName(savedName)
	}
	return "", E.New("taildrop: too many rename attempts for ", name)
}

func nextFileName(name string) string {
	extension := extensionSuffix.FindString(strings.TrimPrefix(name, "."))
	name = strings.TrimSuffix(name, extension)
	var sequence uint64
	if numberSuffix.MatchString(name) {
		separatorIndex := strings.LastIndex(name, " (")
		sequence, _ = strconv.ParseUint(name[separatorIndex+len(" ("):len(name)-len(")")], 10, 64)
		if sequence > 0 {
			name = name[:separatorIndex]
		}
	}
	return name + " (" + strconv.FormatUint(sequence+1, 10) + ")" + extension
}

func filesIdentical(root *filemanager.Root, leftName string, rightName string, leftSize int64) (bool, error) {
	rightInfo, err := root.Stat(rightName)
	if err != nil {
		return false, err
	}
	if rightInfo.Size() != leftSize {
		return false, nil
	}
	leftSum, err := fileChecksum(root, leftName)
	if err != nil {
		return false, err
	}
	rightSum, err := fileChecksum(root, rightName)
	if err != nil {
		return false, err
	}
	return leftSum == rightSum, nil
}

func fileChecksum(root *filemanager.Root, name string) ([sha256.Size]byte, error) {
	var sum [sha256.Size]byte
	file, err := root.Open(name)
	if err != nil {
		return sum, err
	}
	defer file.Close()
	hash := sha256.New()
	_, err = io.Copy(hash, file)
	if err != nil {
		return sum, err
	}
	copy(sum[:], hash.Sum(nil))
	return sum, nil
}
