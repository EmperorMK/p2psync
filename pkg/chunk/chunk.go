// Package chunk splits files into content-addressed blocks and hashes them.
// Block hashing uses SHA-256; the FileHash is a Merkle-style digest over the
// ordered block hashes, which makes any single-block corruption detectable
// without downloading the whole file.
package chunk

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
)

// DefaultChunkSize is the default block size (1 MiB).
const DefaultChunkSize = 1 << 20

// MaxChunkSize bounds the block size accepted from any peer's metadata.
const MaxChunkSize = 8 << 20

// Block describes one content-addressed chunk of a file.
type Block struct {
	Index int    `json:"index"`
	Hash  string `json:"hash"` // hex sha256 of the block bytes
	Size  int64  `json:"size"`
}

// HashBytes returns the hex sha256 of b.
func HashBytes(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// Split reads r and returns its blocks at the given chunk size.
// chunkSize must be > 0 and <= MaxChunkSize.
func Split(r io.Reader, chunkSize int) ([]Block, int64, error) {
	if chunkSize <= 0 || chunkSize > MaxChunkSize {
		return nil, 0, fmt.Errorf("chunk: invalid chunk size %d", chunkSize)
	}
	var blocks []Block
	var total int64
	buf := make([]byte, chunkSize)
	for idx := 0; ; idx++ {
		n, err := io.ReadFull(r, buf)
		if n == 0 && err == io.EOF {
			break
		}
		if err != nil && err != io.ErrUnexpectedEOF && err != io.EOF {
			return nil, 0, err
		}
		b := buf[:n]
		blocks = append(blocks, Block{Index: idx, Hash: HashBytes(b), Size: int64(n)})
		total += int64(n)
		if err == io.EOF || err == io.ErrUnexpectedEOF {
			break
		}
	}
	return blocks, total, nil
}

// FileHash computes the deterministic whole-file digest from ordered block
// hashes: SHA-256 over each 32-byte block digest concatenated, prefixed by
// the total size (8 bytes) so empty vs short files cannot collide.
func FileHash(blocks []Block, total int64) string {
	h := sha256.New()
	var sz [8]byte
	for i := 0; i < 8; i++ {
		sz[i] = byte(total >> (8 * (7 - i)))
	}
	h.Write(sz[:])
	for _, b := range blocks {
		raw, err := hex.DecodeString(b.Hash)
		if err != nil {
			return ""
		}
		h.Write(raw)
	}
	return hex.EncodeToString(h.Sum(nil))
}
