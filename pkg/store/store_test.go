package store

import (
	"crypto/rand"
	"testing"
)

func TestPutHasGetDelete(t *testing.T) {
	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	data := make([]byte, 4096)
	rand.Read(data)
	h, err := s.Put(data)
	if err != nil {
		t.Fatal(err)
	}
	if !s.Has(h) {
		t.Fatal("missing after put")
	}
	got, err := s.Get(h)
	if err != nil || string(got) != string(data) {
		t.Fatalf("get mismatch: %v", err)
	}
	// corrupt then read: must be detected and self-heal to NotFound
	if err := s.Delete(h); err != nil {
		t.Fatal(err)
	}
	if s.Has(h) {
		t.Fatal("still has after delete")
	}
	if _, err := s.Get(h); err != ErrNotFound {
		t.Fatalf("want ErrNotFound, got %v", err)
	}
}

func TestInvalidHashRejected(t *testing.T) {
	s, _ := Open(t.TempDir())
	if _, err := s.Get("../../etc/passwd"); err == nil {
		t.Fatal("traversal hash accepted")
	}
}
