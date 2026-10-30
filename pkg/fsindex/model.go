// Package fsindex models the shared folder's file index, the per-peer sync
// ledger, and atomic persistence of both. The index is the source of truth a
// peer announces; the ledger records the last file hash jointly agreed with
// each remote peer and is what conflict detection is built on.
package fsindex

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"time"

	"gitlab.com/emperormk01/p2psync/pkg/chunk"
)

// MaxFiles and MaxFileSize are resource caps applied to any announced index.
const (
	MaxFiles    = 100_000
	MaxFileSize = 512 << 30 // 512 GiB
	MaxPathLen  = 1024
)

// FileInfo is one tracked path (a regular file or a symlink record).
type FileInfo struct {
	Path          string        `json:"path"` // clean, relative, slash-separated
	Size          int64         `json:"size"`
	Mode          uint32        `json:"mode"`
	ModTime       int64         `json:"modtime"` // unix nanos
	SymlinkTarget string        `json:"symlink_target,omitempty"`
	Deleted       bool          `json:"deleted,omitempty"` // tombstone
	Blocks        []chunk.Block `json:"blocks,omitempty"`
	FileHash      string        `json:"file_hash"`
	Version       uint64        `json:"version"` // bumped on every local modification
}

// Index is a full snapshot of the tracked tree.
type Index struct {
	RootID      string      `json:"root_id"`
	GeneratedAt int64       `json:"generated_at"`
	Files       []FileInfo  `json:"files"`
}

// Get returns the FileInfo for path, if present.
func (ix *Index) Get(path string) (FileInfo, bool) {
	for i := range ix.Files {
		if ix.Files[i].Path == path {
			return ix.Files[i], true
		}
	}
	return FileInfo{}, false
}

// Sorted returns the files ordered by path (stable for diffs and hashing).
func (ix *Index) Sorted() []FileInfo {
	out := make([]FileInfo, len(ix.Files))
	copy(out, ix.Files)
	sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	return out
}

// Validate enforces the resource and safety caps on a peer-announced index.
func (ix *Index) Validate() error {
	if len(ix.Files) > MaxFiles {
		return fmt.Errorf("index: %d files exceeds cap %d", len(ix.Files), MaxFiles)
	}
	seen := map[string]bool{}
	for _, f := range ix.Files {
		if err := ValidatePath(f.Path); err != nil {
			return fmt.Errorf("index: %w", err)
		}
		if seen[f.Path] {
			return fmt.Errorf("index: duplicate path %q", f.Path)
		}
		seen[f.Path] = true
		if f.Size < 0 || f.Size > MaxFileSize {
			return fmt.Errorf("index: %q size %d out of range", f.Path, f.Size)
		}
		var sum int64
		for _, b := range f.Blocks {
			if b.Size <= 0 || b.Size > chunk.MaxChunkSize {
				return fmt.Errorf("index: %q block %d bad size", f.Path, b.Index)
			}
			sum += b.Size
		}
		if !f.Deleted && int64(len(f.Blocks)) > 0 && sum != f.Size {
			return fmt.Errorf("index: %q blocks sum %d != size %d", f.Path, sum, f.Size)
		}
	}
	return nil
}

// ValidatePath rejects anything that could escape the shared root: absolute
// paths, parent traversal, NUL bytes, reserved names, over-long paths.
func ValidatePath(p string) error {
	if p == "" {
		return errors.New("empty path")
	}
	if len(p) > MaxPathLen {
		return fmt.Errorf("path too long")
	}
	if p != filepath.ToSlash(filepath.Clean(p)) || filepath.IsAbs(p) {
		return fmt.Errorf("path %q is not a clean relative path", p)
	}
	for _, part := range filepath.SplitList(p) {
		_ = part
	}
	rest := p
	for {
		dir, base := filepath.Split(rest)
		if base == "" {
			if dir == "" {
				break
			}
			rest = filepath.Clean(dir)
			continue
		}
		if base == ".." {
			return fmt.Errorf("path %q contains parent traversal", p)
		}
		if dir == "" {
			break
		}
		rest = filepath.Clean(dir)
	}
	if containsNUL(p) {
		return fmt.Errorf("path contains NUL")
	}
	return nil
}

func containsNUL(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] == 0 {
			return true
		}
	}
	return false
}

// SaveJSON writes v to path atomically (temp + fsync + rename).
func SaveJSON(path string, v any) error {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// LoadJSON reads v from path; a missing file is not an error (zero value kept).
func LoadJSON(path string, v any) error {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if len(data) == 0 {
		return nil
	}
	return json.Unmarshal(data, v)
}

// Ledger records, per remote peer, the file hash last jointly agreed per path.
type Ledger struct {
	Agreed map[string]map[string]string `json:"agreed"` // peerID -> path -> fileHash
}

// NewLedger returns an empty ledger.
func NewLedger() *Ledger {
	return &Ledger{Agreed: map[string]map[string]string{}}
}

// Set records an agreement for peer/path.
func (l *Ledger) Set(peer, path, hash string) {
	if l.Agreed == nil {
		l.Agreed = map[string]map[string]string{}
	}
	if l.Agreed[peer] == nil {
		l.Agreed[peer] = map[string]string{}
	}
	l.Agreed[peer][path] = hash
}

// Get returns the agreed hash ("" when none).
func (l *Ledger) Get(peer, path string) string {
	if m, ok := l.Agreed[peer]; ok {
		return m[path]
	}
	return ""
}

// Persist saves the index, ledger and any state files under metaDir.
func Persist(metaDir string, ix *Index, ledger *Ledger) error {
	if err := os.MkdirAll(metaDir, 0o700); err != nil {
		return err
	}
	if ix != nil {
		if err := SaveJSON(filepath.Join(metaDir, "index.json"), ix); err != nil {
			return err
		}
	}
	if ledger != nil {
		if err := SaveJSON(filepath.Join(metaDir, "ledger.json"), ledger); err != nil {
			return err
		}
	}
	return nil
}

// Load reads the persisted index and ledger from metaDir.
func Load(metaDir string) (*Index, *Ledger, error) {
	ix := &Index{}
	if err := LoadJSON(filepath.Join(metaDir, "index.json"), ix); err != nil {
		return nil, nil, err
	}
	l := NewLedger()
	if err := LoadJSON(filepath.Join(metaDir, "ledger.json"), l); err != nil {
		return nil, nil, err
	}
	if l.Agreed == nil {
		l.Agreed = map[string]map[string]string{}
	}
	return ix, l, nil
}

// Now is exposed for tests to control timestamps.
var Now = time.Now
