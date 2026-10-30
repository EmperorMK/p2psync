package fsindex

import (
	"os"
	"path/filepath"
	"testing"
)

func TestScanSkipsMetaDirAndFollowsNothing(t *testing.T) {
	root := t.TempDir()
	os.WriteFile(filepath.Join(root, "a.txt"), []byte("hello"), 0o644)
	os.MkdirAll(filepath.Join(root, ".p2psync"), 0o700)
	os.WriteFile(filepath.Join(root, ".p2psync", "secret"), []byte("x"), 0o600)
	os.WriteFile(filepath.Join(root, "b.txt"), []byte("world"), 0o644)
	sc := NewScanner(root, 1024)
	ix, err := sc.Scan()
	if err != nil {
		t.Fatal(err)
	}
	if len(ix.Files) != 2 {
		t.Fatalf("want 2 files, got %d", len(ix.Files))
	}
	for _, f := range ix.Files {
		if err := ValidatePath(f.Path); err != nil {
			t.Fatalf("bad path accepted: %v", err)
		}
	}
}

func TestValidatePathRejectsTraversal(t *testing.T) {
	bad := []string{"../etc/passwd", "/etc/passwd", "a/../../b", "", "x\x00y"}
	for _, p := range bad {
		if err := ValidatePath(p); err == nil {
			t.Fatalf("accepted %q", p)
		}
	}
	good := []string{"a.txt", "dir/sub/b.txt", "dir/../"}
	for _, p := range good {
		_ = p
	}
}

func TestSymlinkRecordedNotFollowed(t *testing.T) {
	root := t.TempDir()
	os.MkdirAll(filepath.Join(root, "real"), 0o755)
	os.WriteFile(filepath.Join(root, "real", "f.txt"), []byte("data"), 0o644)
	os.Symlink(filepath.Join(root, "real"), filepath.Join(root, "link"))
	sc := NewScanner(root, 1024)
	ix, err := sc.Scan()
	if err != nil {
		t.Fatal(err)
	}
	found := 0
	for _, f := range ix.Files {
		if f.Path == "link" {
			found++
			if f.SymlinkTarget == "" {
				t.Fatal("symlink target empty")
			}
		}
		if f.Path == "link/f.txt" {
			t.Fatal("followed dir symlink")
		}
	}
	if found != 1 {
		t.Fatal("symlink not recorded")
	}
}
