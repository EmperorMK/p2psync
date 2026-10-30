package sync

// Multi-peer integration: a three-node star converging through a hub, and a
// concurrent-edit conflict resolved at the hub with the loser preserved.

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestStarConvergence: leafA writes, the hub relays to leafB without the
// leaves ever talking to each other; then the reverse direction.
func TestStarConvergence(t *testing.T) {
	hub, a, b := newPeer(t), newPeer(t), newPeer(t)
	scanPersist(t, hub)
	scanPersist(t, a)
	scanPersist(t, b)

	writeFile(t, a.root, "report.md", 90_000)
	scanPersist(t, a)
	if _, err := runSyncPair(t, hub, a); err != nil { // hub pulls from leaf A
		t.Fatal(err)
	}
	scanPersist(t, hub)
	if _, err := runSyncPair(t, b, hub); err != nil { // leaf B pulls from hub
		t.Fatal(err)
	}
	fileEq(t, filepath.Join(b.root, "report.md"), filepath.Join(a.root, "report.md"))

	// Reverse: leaf B edits and adds a new file; both flow back through the hub.
	writeFile(t, b.root, "report.md", 60_000)
	writeFile(t, b.root, "b-only.txt", 45_000)
	scanPersist(t, b)
	if _, err := runSyncPair(t, hub, b); err != nil { // hub pulls from leaf B
		t.Fatal(err)
	}
	scanPersist(t, hub)
	if _, err := runSyncPair(t, a, hub); err != nil { // leaf A pulls from hub
		t.Fatal(err)
	}
	fileEq(t, filepath.Join(a.root, "report.md"), filepath.Join(b.root, "report.md"))
	fileEq(t, filepath.Join(a.root, "b-only.txt"), filepath.Join(b.root, "b-only.txt"))
}

// TestConcurrentLeafConflicts: A and B both edit the same agreed file before
// either has seen the other's version. Both push to the hub; A's copy is
// newer, so the hub converges on it and preserves B's as a conflict file.
func TestConcurrentLeafConflicts(t *testing.T) {
	hub, a, b := newPeer(t), newPeer(t), newPeer(t)
	writeFile(t, a.root, "shared.txt", 30_000)
	writeFile(t, b.root, "shared.txt", 30_000)
	writeFile(t, hub.root, "shared.txt", 30_000)
	scanPersist(t, hub)
	scanPersist(t, a)
	scanPersist(t, b)

	// Establish agreement: hub pulls from A, then leaf B pulls from the hub.
	if _, err := runSyncPair(t, hub, a); err != nil {
		t.Fatal(err)
	}
	scanPersist(t, hub)
	if _, err := runSyncPair(t, b, hub); err != nil {
		t.Fatal(err)
	}
	scanPersist(t, b)

	// Diverge concurrently, B marginally later on the clock so newer-wins has
	// a deterministic winner.
	writeFile(t, a.root, "shared.txt", 31_000)
	scanPersist(t, a)
	time.Sleep(2 * time.Millisecond)
	writeFile(t, b.root, "shared.txt", 32_000)
	scanPersist(t, b)

	if _, err := runSyncPair(t, hub, b); err != nil { // hub takes b's newer version
		t.Fatal(err)
	}
	scanPersist(t, hub)
	if _, err := runSyncPair(t, a, hub); err != nil { // a pulls; a's copy loses and is preserved
		t.Fatal(err)
	}
	scanPersist(t, a)

	bCopy, err := os.ReadFile(filepath.Join(b.root, "shared.txt"))
	if err != nil {
		t.Fatal(err)
	}
	hubCopy, err := os.ReadFile(filepath.Join(hub.root, "shared.txt"))
	if err != nil {
		t.Fatal(err)
	}
	if len(hubCopy) != len(bCopy) {
		t.Fatalf("hub did not converge on b's newer copy (%d vs %d bytes)", len(hubCopy), len(bCopy))
	}
	aCopy, err := os.ReadFile(filepath.Join(a.root, "shared.txt"))
	if err != nil {
		t.Fatal(err)
	}
	if len(aCopy) != len(bCopy) {
		t.Fatalf("leaf A did not converge on b's newer copy (%d vs %d bytes)", len(aCopy), len(bCopy))
	}
	found := false
	entries, _ := os.ReadDir(a.root)
	for _, e := range entries {
		if strings.Contains(e.Name(), "conflict-") {
			found = true
		}
	}
	if !found {
		t.Fatal("leaf A did not preserve its losing copy as a conflict file")
	}
}
