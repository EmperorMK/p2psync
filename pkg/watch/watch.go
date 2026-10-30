// Package watch implements near-real-time change detection with Linux
// inotify (stdlib syscall, no external dependencies) and a portable polling
// fallback. It emits coalesced relative-path events for the sync engine.
package watch

import (
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"gitlab.com/emperormk01/p2psync/pkg/fsindex"
)

// Event is one detected change under the watched root.
type Event struct {
	Path string // slash-separated path relative to the root
	Kind string // "write", "create", "remove", "rename"
}

// Watcher follows a directory tree. After Close, Events is closed.
type Watcher struct {
	root  string
	minMs int // coalesce window

	Events <-chan Event

	stop     chan struct{}
	stopOnce sync.Once
	wg       sync.WaitGroup
}

const coalesceWindow = 250 * time.Millisecond

// New watches root recursively with inotify where available and falls back
// to periodic scanning otherwise. minIntervalMs sets the polling interval
// for the fallback; 0 means 2 seconds.
func New(root string, minIntervalMs int) (*Watcher, error) {
	if minIntervalMs <= 0 {
		minIntervalMs = 2000
	}
	abs, err := filepath.Abs(root)
	if err != nil {
		return nil, err
	}
	ch := make(chan Event, 256)
	w := &Watcher{root: abs, minMs: minIntervalMs, Events: ch, stop: make(chan struct{})}

	if inotifyAvailable() {
		if err := w.runInotify(ch); err != nil {
			return nil, err
		}
	} else {
		w.runPolling(ch)
	}
	return w, nil
}

func (w *Watcher) Close() {
	w.stopOnce.Do(func() { close(w.stop) })
}

func inotifyAvailable() bool {
	fd, err := syscall.InotifyInit1(syscall.IN_CLOEXEC)
	if err != nil {
		return false
	}
	syscall.Close(fd)
	return true
}

const (
	inCreate     = 0x00000100
	inDelete     = 0x00000200
	inCloseWrite = 0x00000008
	inMovedFrom  = 0x00000040
	inMovedTo    = 0x00000080
	inOnlyDir    = 0x01000000
	inExclUnlink = 0x04000000
)

// dirWatcher owns the inotify fd and the set of watched directory paths.
type dirWatcher struct {
	fd    int
	root  string
	mu    sync.Mutex
	paths map[int32]string // watch descriptor -> relative dir path
}

func (w *Watcher) runInotify(ch chan<- Event) error {
	fd, err := syscall.InotifyInit1(syscall.IN_CLOEXEC)
	if err != nil {
		return err
	}
	dw := &dirWatcher{fd: fd, root: w.root, paths: map[int32]string{}}

	add := func(abs, rel string) error {
		wd, err := syscall.InotifyAddWatch(fd, abs, inCreate|inDelete|inCloseWrite|inMovedFrom|inMovedTo|inOnlyDir|inExclUnlink)
		if err != nil {
			return err
		}
		dw.mu.Lock()
		dw.paths[int32(wd)] = rel
		dw.mu.Unlock()
		return nil
	}
	// Watch the root and every subdirectory (files are watched implicitly by
	// their parent directory, which survives replaces thanks to the
	// directory-level mask).
	err = filepath.Walk(w.root, func(p string, info os.FileInfo, werr error) error {
		if werr != nil {
			return nil // racing deletes are fine
		}
		if info.IsDir() {
			rel, _ := filepath.Rel(w.root, p)
			if rel == "." {
				rel = ""
			}
			if err := add(p, rel); err != nil && err != syscall.ENOSPC {
				return err
			}
		}
		return nil
	})
	if err != nil {
		syscall.Close(fd)
		return err
	}

	w.wg.Add(1)
	go func() {
		defer w.wg.Done()
		defer syscall.Close(fd)
		defer close(ch)
		buf := make([]byte, 64*1024)
		pending := map[string]Event{}
		flush := time.NewTicker(coalesceWindow)
		defer flush.Stop()
		emit := func() {
			for _, ev := range pending {
				select {
				case ch <- ev:
				case <-w.stop:
					return
				}
			}
			pending = map[string]Event{}
		}
		for {
			select {
			case <-w.stop:
				emit()
				return
			case <-flush.C:
				emit()
			default:
			}
			// Non-blocking-ish read: a 100ms deadline keeps the stop path live.
			syscall.SetNonblock(fd, true)
			n, err := syscall.Read(fd, buf)
			if err != nil {
				select {
				case <-w.stop:
					emit()
					return
				case <-time.After(100 * time.Millisecond):
					continue
				}
			}
			dw.dispatch(buf[:n], pending)
		}
	}()
	return nil
}

func (dw *dirWatcher) dispatch(buf []byte, pending map[string]Event) {
	dw.mu.Lock()
	defer dw.mu.Unlock()
	for len(buf) >= syscall.SizeofInotifyEvent {
		wd := int32(hostEndian.Uint32(buf[0:4]))
		mask := hostEndian.Uint32(buf[4:8])
		nameLen := hostEndian.Uint32(buf[12:16])
		var name string
		if nameLen > 0 && int(nameLen) <= len(buf)-syscall.SizeofInotifyEvent {
			name = strings.TrimRight(string(buf[syscall.SizeofInotifyEvent:syscall.SizeofInotifyEvent+nameLen]), "\x00")
		}
		buf = buf[syscall.SizeofInotifyEvent+nameLen:]

		dir, ok := dw.paths[wd]
		if !ok {
			continue
		}
		rel := dir
		if name != "" {
			if rel == "" {
				rel = name
			} else {
				rel = dir + "/" + name
			}
		}
		if mask&inOnlyDir != 0 { // internal self-rename noise
			continue
		}
		switch {
		case mask&inCreate != 0:
			pending[rel] = Event{Path: rel, Kind: "create"}
			// A new subdirectory also needs its own watch.
			if st, err := os.Stat(filepath.Join(dw.root, filepath.FromSlash(rel))); err == nil && st.IsDir() {
				if wd2, err := syscall.InotifyAddWatch(dw.fd, filepath.Join(dw.root, filepath.FromSlash(rel)), inCreate|inDelete|inCloseWrite|inMovedFrom|inMovedTo|inOnlyDir|inExclUnlink); err == nil {
					dw.paths[int32(wd2)] = rel
				}
			}
		case mask&inCloseWrite != 0:
			pending[rel] = Event{Path: rel, Kind: "write"}
		case mask&inDelete != 0:
			pending[rel] = Event{Path: rel, Kind: "remove"}
		case mask&inMovedFrom != 0:
			pending[rel] = Event{Path: rel, Kind: "remove"}
		case mask&inMovedTo != 0:
			pending[rel] = Event{Path: rel, Kind: "create"}
		}
		if mask&inIgnoreQ_Overflow != 0 {
			// Queue overflow: fall back to a full rescan signal.
			pending[""] = Event{Path: "", Kind: "overflow"}
		}
	}
}

// inIgnoreQOverflow is the inotify queue-overflow bit.
const inIgnoreQ_Overflow = 0x00004000

func (w *Watcher) runPolling(ch chan<- Event) {
	w.wg.Add(1)
	go func() {
		defer w.wg.Done()
		defer close(ch)
		var prev map[string]fsindex.FileInfo
		scanner := fsindex.NewScanner(w.root, 1<<20)
		first := true
		tick := time.NewTicker(time.Duration(w.minMs) * time.Millisecond)
		defer tick.Stop()
		for {
			select {
			case <-w.stop:
				return
			case <-tick.C:
			}
			ix, err := scanner.Scan()
			if err != nil {
				continue
			}
			cur := make(map[string]fsindex.FileInfo, len(ix.Files))
			for _, fi := range ix.Files {
				cur[fi.Path] = fi
			}
			if first {
				prev = cur
				first = false
				continue
			}
			for path, fi := range cur {
				old, ok := prev[path]
				if !ok {
					ch <- Event{Path: path, Kind: "create"}
				} else if old.FileHash != fi.FileHash {
					ch <- Event{Path: path, Kind: "write"}
				}
			}
			for path := range prev {
				if _, ok := cur[path]; !ok {
					ch <- Event{Path: path, Kind: "remove"}
				}
			}
			prev = cur
		}
	}()
}

// Wait blocks until the watcher stops; useful in tests.
func (w *Watcher) Wait() { w.wg.Wait() }

func (w *Watcher) String() string { return "watcher(" + w.root + ")" }
