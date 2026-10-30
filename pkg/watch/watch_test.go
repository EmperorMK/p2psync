package watch

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestWatcherDetectsWriteAndCreate(t *testing.T) {
	root := t.TempDir()
	w, err := New(root, 100)
	if err != nil {
		t.Skipf("no inotify here: %v", err)
	}
	defer w.Close()

	time.Sleep(100 * time.Millisecond)
	os.WriteFile(filepath.Join(root, "a.txt"), []byte("one"), 0o644)
	os.Mkdir(filepath.Join(root, "sub"), 0o755)

	deadline := time.After(3 * time.Second)
	seen := map[string]bool{}
	for len(seen) < 2 {
		select {
		case ev, ok := <-w.Events:
			if !ok {
				t.Fatal("event channel closed early")
			}
			seen[ev.Path] = true
		case <-deadline:
			t.Fatalf("timed out; saw %v", seen)
		}
	}
	if !seen["a.txt"] || !seen["sub"] {
		t.Fatalf("missing events: %v", seen)
	}
}
