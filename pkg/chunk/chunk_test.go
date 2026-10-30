package chunk

import (
	"bytes"
	"crypto/rand"
	"strings"
	"testing"
)

func TestSplitReassemble(t *testing.T) {
	data := make([]byte, (2<<20)+12345)
	rand.Read(data)
	blocks, total, err := Split(bytes.NewReader(data), 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	if total != int64(len(data)) {
		t.Fatalf("total %d != %d", total, len(data))
	}
	for i, b := range blocks {
		if b.Index != i {
			t.Fatalf("block %d has index %d", i, b.Index)
		}
	}
	if FileHash(blocks, total) == "" {
		t.Fatal("empty filehash")
	}
	if FileHash(blocks, total) != FileHash(blocks, total) {
		t.Fatal("nondeterministic filehash")
	}
}

func TestSplitEmpty(t *testing.T) {
	blocks, total, err := Split(strings.NewReader(""), 1024)
	if err != nil || total != 0 || len(blocks) != 0 {
		t.Fatalf("empty split: %v %d %d", err, total, len(blocks))
	}
}

func TestChunkSizeBounds(t *testing.T) {
	if _, _, err := Split(strings.NewReader("x"), 0); err == nil {
		t.Fatal("zero size accepted")
	}
	if _, _, err := Split(strings.NewReader("x"), MaxChunkSize+1); err == nil {
		t.Fatal("oversize accepted")
	}
}
