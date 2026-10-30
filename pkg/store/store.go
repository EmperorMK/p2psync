// Package store implements the content-addressed block store. Blocks are
// immutable, keyed by their hex SHA-256, written atomically (temp + rename)
// and shared across all files, which is what makes resumable and parallel
// transfers safe: any block present is a verified block.
package store

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// ErrNotFound is returned when a block is not present.
var ErrNotFound = errors.New("store: block not found")

// Store is a filesystem-backed content-addressed blob store rooted at dir.
type Store struct {
	dir string
}

// Open returns the store rooted at dir, creating it if needed.
func Open(dir string) (*Store, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	return &Store{dir: dir}, nil
}

// Dir returns the store root.
func (s *Store) Dir() string { return s.dir }

func (s *Store) path(hash string) (string, error) {
	if len(hash) != 64 || !isHex(hash) {
		return "", fmt.Errorf("store: invalid hash %q", hash)
	}
	return filepath.Join(s.dir, hash[:2], hash[2:4], hash), nil
}

func isHex(s string) bool {
	for _, c := range s {
		if !strings.ContainsRune("0123456789abcdef", c) {
			return false
		}
	}
	return true
}

// Has reports whether the block with the given hex hash exists.
func (s *Store) Has(hash string) bool {
	p, err := s.path(hash)
	if err != nil {
		return false
	}
	_, err = os.Stat(p)
	return err == nil
}

// Put writes data under its own hash and returns it. Existing blocks are
// never rewritten (content-addressed immutability).
func (s *Store) Put(data []byte) (string, error) {
	sum := sha256.Sum256(data)
	hash := hex.EncodeToString(sum[:])
	if s.Has(hash) {
		return hash, nil
	}
	p, err := s.path(hash)
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return "", err
	}
	tmp := p + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return "", err
	}
	if err := os.Rename(tmp, p); err != nil {
		os.Remove(tmp)
		return "", err
	}
	return hash, nil
}

// Get reads the block with the given hash, verifying it against the key on
// the way out. A stored block that no longer hashes correctly is deleted and
// reported as missing.
func (s *Store) Get(hash string) ([]byte, error) {
	p, err := s.path(hash)
	if err != nil {
		return nil, err
	}
	data, err := os.ReadFile(p)
	if errors.Is(err, os.ErrNotExist) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(data)
	if hex.EncodeToString(sum[:]) != hash {
		os.Remove(p)
		return nil, ErrNotFound
	}
	return data, nil
}

// Size returns the stored size of the block.
func (s *Store) Size(hash string) (int64, error) {
	p, err := s.path(hash)
	if err != nil {
		return 0, err
	}
	st, err := os.Stat(p)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return 0, ErrNotFound
		}
		return 0, err
	}
	return st.Size(), nil
}

// Delete removes a block; missing blocks are not an error.
func (s *Store) Delete(hash string) error {
	p, err := s.path(hash)
	if err != nil {
		return err
	}
	if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

// Count returns the number of stored blocks (walks the tree).
func (s *Store) Count() (int, error) {
	n := 0
	err := filepath.WalkDir(s.dir, func(_ string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.Type().IsRegular() {
			n++
		}
		return nil
	})
	return n, err
}

// ReadFrom is a convenience: stream a block's bytes into w.
func (s *Store) ReadFrom(hash string, w io.Writer) error {
	data, err := s.Get(hash)
	if err != nil {
		return err
	}
	_, err = w.Write(data)
	return err
}
