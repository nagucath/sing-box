package taildrop

import (
	"cmp"
	"context"
	"io"
	"net/http"
	"os"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-tailscale"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
	"github.com/sagernet/sing/service/filemanager"
)

const (
	expiryDelay      = time.Hour
	deleteRetryDelay = 5 * time.Second
)

type InboxOptions struct {
	Context   context.Context
	Logger    logger.ContextLogger
	Directory string
	Client    *tailscale.Client
	OnEvent   func(Event)
}

type EventType uint8

const (
	EventReceiveStarted EventType = iota
	EventReceiveFinished
)

type Event struct {
	Type       EventType
	SenderID   string
	SenderName string
	Name       string
	SavedName  string
	Err        error
}

type ReceivedFile struct {
	Name       string
	Size       int64
	SenderName string
	ModTime    time.Time
}

type Transfer struct {
	Name          string
	Size          int64
	ReceivedBytes int64
	SenderID      string
	SenderName    string
}

type Inbox struct {
	ctx       context.Context
	logger    logger.ContextLogger
	directory string
	onEvent   func(Event)

	renameAccess  sync.Mutex
	receivedCount atomic.Int64
	emptySince    atomic.Int64

	access      sync.Mutex
	closed      bool
	changed     chan struct{}
	transfers   map[string]*transfer
	senderNames map[string]string
	unread      map[string]bool
	expiry      map[string]*time.Timer
}

func NewInbox(options InboxOptions) *Inbox {
	inbox := &Inbox{
		ctx:         options.Context,
		logger:      options.Logger,
		directory:   options.Directory,
		onEvent:     options.OnEvent,
		changed:     make(chan struct{}),
		transfers:   make(map[string]*transfer),
		senderNames: make(map[string]string),
		unread:      make(map[string]bool),
		expiry:      make(map[string]*time.Timer),
	}
	if inbox.logger == nil {
		inbox.logger = logger.NOP()
	}
	if inbox.onEvent == nil {
		inbox.onEvent = func(Event) {}
	}
	inbox.emptySince.Store(-1)
	options.Client.HandlePeerAPI(putPath, http.HandlerFunc(inbox.serveHTTP))
	go inbox.sweep()
	return inbox
}

func (i *Inbox) sweep() {
	root, err := filemanager.OpenRoot(i.ctx, i.directory)
	if err != nil {
		return
	}
	defer root.Close()
	entries, err := root.ReadDir(".")
	if err != nil {
		return
	}
	now := time.Now()
	for _, entry := range entries {
		if !entry.Type().IsRegular() {
			continue
		}
		name := entry.Name()
		switch {
		case strings.HasSuffix(name, partialSuffix):
			information, err := entry.Info()
			if err != nil {
				continue
			}
			i.scheduleExpiry(name, expiryDelay-now.Sub(information.ModTime()))
		case strings.HasSuffix(name, deletedSuffix):
			err = root.Remove(strings.TrimSuffix(name, deletedSuffix))
			if err == nil || os.IsNotExist(err) {
				err = root.Remove(name)
				if err == nil || os.IsNotExist(err) {
					continue
				}
			}
			i.scheduleExpiry(name, expiryDelay)
		}
	}
}

func (i *Inbox) Close() error {
	i.access.Lock()
	if i.closed {
		i.access.Unlock()
		return nil
	}
	i.closed = true
	for _, timer := range i.expiry {
		timer.Stop()
	}
	clear(i.expiry)
	close(i.changed)
	transfers := make([]*transfer, 0, len(i.transfers))
	for _, active := range i.transfers {
		transfers = append(transfers, active)
	}
	i.access.Unlock()
	for _, active := range transfers {
		active.interrupt()
	}
	return nil
}

func (i *Inbox) Changed() <-chan struct{} {
	i.access.Lock()
	defer i.access.Unlock()
	return i.changed
}

func (i *Inbox) notify() {
	i.access.Lock()
	defer i.access.Unlock()
	if i.closed {
		return
	}
	close(i.changed)
	i.changed = make(chan struct{})
}

func (i *Inbox) readDirectory() ([]os.DirEntry, error) {
	root, err := filemanager.OpenRoot(i.ctx, i.directory)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	return root.ReadDir(".")
}

func (i *Inbox) Files() ([]ReceivedFile, error) {
	i.access.Lock()
	closed := i.closed
	i.access.Unlock()
	if closed {
		return nil, os.ErrClosed
	}
	entries, err := i.readDirectory()
	if err != nil {
		return nil, E.Cause(err, "taildrop: read directory")
	}
	present := make(map[string]bool, len(entries))
	deleted := make(map[string]bool)
	for _, entry := range entries {
		if !entry.Type().IsRegular() {
			continue
		}
		name := entry.Name()
		present[name] = true
		if baseName, isMarker := strings.CutSuffix(name, deletedSuffix); isMarker {
			deleted[baseName] = true
		}
	}
	var files []ReceivedFile
	i.access.Lock()
	for _, entry := range entries {
		name := entry.Name()
		if !entry.Type().IsRegular() ||
			strings.HasSuffix(name, partialSuffix) ||
			strings.HasSuffix(name, deletedSuffix) ||
			deleted[name] {
			continue
		}
		information, err := entry.Info()
		if err != nil {
			continue
		}
		files = append(files, ReceivedFile{
			Name:       name,
			Size:       information.Size(),
			SenderName: i.senderNames[name],
			ModTime:    information.ModTime(),
		})
	}
	for name := range i.senderNames {
		if !present[name] {
			delete(i.senderNames, name)
			delete(i.unread, name)
		}
	}
	i.access.Unlock()
	slices.SortFunc(files, func(left, right ReceivedFile) int {
		return cmp.Or(right.ModTime.Compare(left.ModTime), strings.Compare(left.Name, right.Name))
	})
	return files, nil
}

func (i *Inbox) Waiting() int {
	receivedCount := i.receivedCount.Load()
	if receivedCount == i.emptySince.Load() {
		return 0
	}
	entries, err := i.readDirectory()
	if err != nil {
		return 0
	}
	deleted := make(map[string]bool)
	names := make([]string, 0, len(entries))
	for _, entry := range entries {
		if !entry.Type().IsRegular() {
			continue
		}
		name := entry.Name()
		if baseName, isMarker := strings.CutSuffix(name, deletedSuffix); isMarker {
			deleted[baseName] = true
			continue
		}
		if !strings.HasSuffix(name, partialSuffix) {
			names = append(names, name)
		}
	}
	var count int
	for _, name := range names {
		if !deleted[name] {
			count++
		}
	}
	if count == 0 {
		i.emptySince.Store(receivedCount)
	}
	return count
}

func (i *Inbox) Transfers() []Transfer {
	i.access.Lock()
	active := make([]*transfer, 0, len(i.transfers))
	for _, current := range i.transfers {
		active = append(active, current)
	}
	i.access.Unlock()
	slices.SortFunc(active, func(left, right *transfer) int {
		return left.started.Compare(right.started)
	})
	transfers := make([]Transfer, 0, len(active))
	for _, current := range active {
		current.access.Lock()
		transfers = append(transfers, Transfer{
			Name:          current.name,
			Size:          current.size,
			ReceivedBytes: current.received,
			SenderID:      current.senderID,
			SenderName:    current.senderName,
		})
		current.access.Unlock()
	}
	return transfers
}

func (i *Inbox) Unread() int {
	i.access.Lock()
	defer i.access.Unlock()
	return len(i.unread)
}

func (i *Inbox) MarkRead() {
	i.access.Lock()
	unread := len(i.unread)
	clear(i.unread)
	i.access.Unlock()
	if unread > 0 {
		i.notify()
	}
}

func (i *Inbox) Open(name string) (io.ReadCloser, int64, error) {
	err := validateFileName(name)
	if err != nil {
		return nil, 0, err
	}
	root, err := filemanager.OpenRoot(i.ctx, i.directory)
	if err != nil {
		return nil, 0, err
	}
	defer root.Close()
	_, err = root.Stat(name + deletedSuffix)
	if err == nil {
		return nil, 0, E.Extend(os.ErrNotExist, name)
	}
	file, err := root.Open(name)
	if err != nil {
		return nil, 0, err
	}
	information, err := file.Stat()
	if err != nil {
		file.Close()
		return nil, 0, err
	}
	return file, information.Size(), nil
}

func (i *Inbox) Delete(name string) error {
	err := validateFileName(name)
	if err != nil {
		return err
	}
	root, err := filemanager.OpenRoot(i.ctx, i.directory)
	if err != nil {
		return E.Cause(err, "taildrop: delete received file")
	}
	defer root.Close()
	startedAt := time.Now()
	retryDelay := 10 * time.Millisecond
	for {
		err = root.Remove(name)
		if err == nil || os.IsNotExist(err) {
			break
		}
		if runtime.GOOS != "windows" {
			return E.Cause(err, "taildrop: delete received file")
		}
		if time.Since(startedAt) < deleteRetryDelay {
			select {
			case <-i.ctx.Done():
				return E.Cause(err, "taildrop: delete received file")
			case <-time.After(retryDelay):
				retryDelay = min(retryDelay*2, time.Second)
			}
			continue
		}
		marker, markerErr := root.OpenFile(name+deletedSuffix, os.O_CREATE|os.O_WRONLY, 0o666)
		if markerErr != nil {
			return E.Cause(err, "taildrop: delete received file")
		}
		marker.Close()
		i.scheduleExpiry(name+deletedSuffix, expiryDelay)
		break
	}
	i.access.Lock()
	delete(i.senderNames, name)
	delete(i.unread, name)
	i.access.Unlock()
	i.notify()
	return nil
}

func (i *Inbox) Cancel(senderID string, name string) {
	i.access.Lock()
	active := i.transfers[partialName(name, senderID)]
	i.access.Unlock()
	if active == nil {
		return
	}
	active.canceled.Store(true)
	active.interrupt()
}

func (i *Inbox) scheduleExpiry(name string, delay time.Duration) {
	i.access.Lock()
	defer i.access.Unlock()
	if i.closed || i.expiry[name] != nil {
		return
	}
	i.expiry[name] = time.AfterFunc(max(delay, 0), func() {
		i.expire(name)
	})
}

func (i *Inbox) cancelExpiry(name string) {
	i.access.Lock()
	defer i.access.Unlock()
	timer := i.expiry[name]
	if timer != nil {
		timer.Stop()
		delete(i.expiry, name)
	}
}

func (i *Inbox) expire(name string) {
	i.access.Lock()
	delete(i.expiry, name)
	closed := i.closed
	active := i.transfers[name] != nil
	i.access.Unlock()
	if closed {
		return
	}
	if active {
		i.scheduleExpiry(name, expiryDelay)
		return
	}
	root, err := filemanager.OpenRoot(i.ctx, i.directory)
	if err != nil {
		if !os.IsNotExist(err) {
			i.scheduleExpiry(name, expiryDelay)
		}
		return
	}
	defer root.Close()
	if baseName, isMarker := strings.CutSuffix(name, deletedSuffix); isMarker {
		err = root.Remove(baseName)
		if err != nil && !os.IsNotExist(err) {
			i.scheduleExpiry(name, expiryDelay)
			return
		}
		i.access.Lock()
		delete(i.senderNames, baseName)
		delete(i.unread, baseName)
		i.access.Unlock()
	}
	err = root.Remove(name)
	if err != nil && !os.IsNotExist(err) {
		i.scheduleExpiry(name, expiryDelay)
	}
}
