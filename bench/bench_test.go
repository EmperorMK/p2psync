// Package bench measures transfer throughput, verification overhead and
// recovery performance. Run with: go test ./bench -bench . -benchtime 3x
package bench

import (
	"bytes"
	"crypto/rand"
	"testing"

	"gitlab.com/emperormk01/p2psync/pkg/chunk"
	"gitlab.com/emperormk01/p2psync/pkg/store"
)

func BenchmarkChunkThroughput1MiB(b *testing.B) {
	data := make([]byte, 8<<20)
	rand.Read(data)
	b.SetBytes(int64(len(data)))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, _, err := chunk.Split(bytes.NewReader(data), 1<<20); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkChunkVerify(b *testing.B) {
	data := make([]byte, 1<<20)
	rand.Read(data)
	b.SetBytes(int64(len(data)))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		chunk.HashBytes(data)
	}
}

func BenchmarkStorePut1MiB(b *testing.B) {
	s, _ := store.Open(b.TempDir())
	data := make([]byte, 1<<20)
	rand.Read(data)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := s.Put(data); err != nil {
			b.Fatal(err)
		}
	}
}
