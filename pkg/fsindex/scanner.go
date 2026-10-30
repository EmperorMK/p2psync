package fsindex

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"gitlab.com/emperormk01/p2psync/pkg/chunk"
)

// Scanner walks the shared root and builds an Index. Symlinks are never
// followed: a directory symlink is ignored (recorded as skipped), a file
// symlink is recorded with its target so it can be replicated as a symlink
// rather than copied through. This closes the traversal hole in both
// directions.
type Scanner struct {
	Root       string
	ChunkSize  int
	SkipDirs   map[string]bool
	MaxEntries int
	Skipped    []string
}

// NewScanner returns a scanner over root.
func NewScanner(root string, chunkSize int) *Scanner {
	return &Scanner{Root: root, ChunkSize: chunkSize, MaxEntries: MaxFiles, SkipDirs: map[string]bool{".p2psync": true}}
}

// Scan produces a fresh Index of the tree.
func (s *Scanner) Scan() (*Index, error) {
	ix := &Index{RootID: "default", GeneratedAt: Now().UnixNano()}
	info, err := os.Stat(s.Root)
	if err != nil {
		return nil, fmt.Errorf("scan: root: %w", err)
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("scan: root %q is not a directory", s.Root)
	}
	rootAbs, err := filepath.Abs(s.Root)
	if err != nil {
		return nil, err
	}
	err = filepath.WalkDir(rootAbs, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(rootAbs, path)
		if err != nil {
			return err
		}
		if rel == "." {
			return nil
		}
		name := filepath.Base(rel)
		if d.IsDir() && s.SkipDirs[name] {
			return filepath.SkipDir
		}
		if len(ix.Files) >= s.MaxEntries {
			return fmt.Errorf("scan: more than %d entries, refusing to index", s.MaxEntries)
		}
		ltype, _ := d.Info()
		_ = ltype
		if d.Type()&fs.ModeSymlink != 0 {
			target, terr := os.Readlink(path)
			if terr != nil {
				return nil // unreadable link: skip silently, it may be transient
			}
			st, serr := os.Lstat(path)
			if serr != nil {
				return nil
			}
			if d.IsDir() {
				return filepath.SkipDir // never follow directory symlinks
			}
			ix.Files = append(ix.Files, FileInfo{
				Path: filepath.ToSlash(rel), Size: 0, Mode: uint32(st.Mode()), ModTime: st.ModTime().UnixNano(),
				SymlinkTarget: target,
				FileHash:      chunk.HashBytes([]byte(target)),
			})
			return nil
		}
		if d.IsDir() {
			return nil
		}
		if !d.Type().IsRegular() {
			s.Skipped = append(s.Skipped, rel)
			return nil
		}
		st, err := d.Info()
		if err != nil {
			return nil
		}
		if st.Size() > MaxFileSize {
			return fmt.Errorf("scan: %s is larger than the %d byte cap", rel, MaxFileSize)
		}
		f, err := os.Open(path)
		if err != nil {
			return nil
		}
		blocks, _, err := chunk.Split(f, s.ChunkSize)
		f.Close()
		if err != nil {
			return err
		}
		fh := chunk.FileHash(blocks, st.Size())
		ix.Files = append(ix.Files, FileInfo{
			Path:     filepath.ToSlash(rel),
			Size:     st.Size(),
			Mode:     uint32(st.Mode()),
			ModTime:  st.ModTime().UnixNano(),
			Blocks:   blocks,
			FileHash: fh,
		})
		return nil
	})
	if err != nil {
		return nil, err
	}
	return ix, nil
}

// DetectChanges re-scans and compares against prev, returning files that were
// added, modified or removed (as tombstones). Version counters carry forward
// so every local modification increments the path's version exactly once.
func (s *Scanner) DetectChanges(prev *Index) (*Index, []string, error) {
	fresh, err := s.Scan()
	if err != nil {
		return nil, nil, err
	}
	prevByPath := map[string]FileInfo{}
	for _, f := range prev.Files {
		prevByPath[f.Path] = f
	}
	var changed []string
	for i := range fresh.Files {
		nf := &fresh.Files[i]
		if pf, ok := prevByPath[nf.Path]; ok {
			nf.Version = pf.Version
			if pf.Deleted || pf.FileHash != nf.FileHash || pf.Mode != nf.Mode || pf.ModTime != nf.ModTime || pf.SymlinkTarget != nf.SymlinkTarget {
				nf.Version++
				changed = append(changed, nf.Path)
			}
			delete(prevByPath, nf.Path)
		} else {
			nf.Version = 1
			changed = append(changed, nf.Path)
		}
	}
	// Anything in prev but not on disk now becomes a tombstone.
	for path, pf := range prevByPath {
		if pf.Deleted {
			continue
		}
		fresh.Files = append(fresh.Files, FileInfo{Path: path, Deleted: true, Version: pf.Version + 1, FileHash: ""})
		changed = append(changed, path)
	}
	sortFiles(fresh.Files)
	return fresh, changed, nil
}

func sortFiles(fs []FileInfo) {
	for i := 1; i < len(fs); i++ {
		for j := i; j > 0 && fs[j].Path < fs[j-1].Path; j-- {
			fs[j], fs[j-1] = fs[j-1], fs[j]
		}
	}
}

// Skip reports whether rel is a skipped system path.
func (s *Scanner) Skip(rel string) bool {
	return strings.HasPrefix(rel, ".p2psync")
}
