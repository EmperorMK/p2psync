package sync

import (
	"context"
	"crypto/rand"
	"os"
	"path/filepath"
	"testing"
	"time"

	"gitlab.com/emperormk01/p2psync/pkg/identity"
	"gitlab.com/emperormk01/p2psync/pkg/store"
	"gitlab.com/emperormk01/p2psync/pkg/throttle"
	"gitlab.com/emperormk01/p2psync/pkg/transport"
)

type peer struct {
	root, meta string
	ident      *identity.Identity
	eng        *Engine
}

func newPeer(t *testing.T) *peer {
	t.Helper()
	root := t.TempDir()
	meta := filepath.Join(root, ".p2psync")
	id, err := identity.LoadOrCreate(meta)
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(filepath.Join(meta, "blobs"))
	if err != nil {
		t.Fatal(err)
	}
	p := &peer{root: root, meta: meta, ident: id}
	p.eng = &Engine{Cfg: EngineConfig{
		Root: root, MetaDir: meta, ChunkSize: 1 << 16, MaxParallel: 3,
		Limiter: throttle.New(0), Policy: PolicyNewerWins, Preserve: true,
	}, Ident: id, Store: st}
	return p
}

func (p *peer) listen(t *testing.T) *transport.Listener {
	t.Helper()
	ln, err := transport.NewListener(p.ident, "127.0.0.1:0", transport.Options{OpenMode: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	return ln
}

func writeFile(t *testing.T, root, rel string, size int) {
	t.Helper()
	data := make([]byte, size)
	rand.Read(data)
	p := filepath.Join(root, filepath.FromSlash(rel))
	os.MkdirAll(filepath.Dir(p), 0o755)
	if err := os.WriteFile(p, data, 0o644); err != nil {
		t.Fatal(err)
	}
}

func fileEq(t *testing.T, a, b string) {
	t.Helper()
	da, err1 := os.ReadFile(a)
	db, err2 := os.ReadFile(b)
	if err1 != nil || err2 != nil {
		t.Fatalf("read: %v %v", err1, err2)
	}
	if len(da) != len(db) {
		t.Fatalf("size mismatch %d vs %d", len(da), len(db))
	}
	for i := range da {
		if da[i] != db[i] {
			t.Fatalf("content mismatch at %d", i)
		}
	}
}

func TestTwoWayConvergence(t *testing.T) {
	a, b := newPeer(t), newPeer(t)
	writeFile(t, a.root, "docs/a.txt", 300_000)
	writeFile(t, b.root, "docs/b.txt", 150_000)
	// a scans+persists
	scanPersist(t, a)
	scanPersist(t, b)
	// allowlisting both directions
	_ = a
	res, err := runSyncPair(t, a, b)
	if err != nil {
		t.Fatal(err)
	}
	if res.Downloaded != 1 {
		t.Fatalf("a downloaded %d files, want 1 (b's file): %+v", res.Downloaded, res)
	}
	fileEq(t, filepath.Join(a.root, "docs", "b.txt"), filepath.Join(b.root, "docs", "b.txt"))
	// reverse direction: b pulls a's file
	res2, err := runSyncPair(t, b, a)
	if err != nil {
		t.Fatal(err)
	}
	if res2.Downloaded != 1 {
		t.Fatalf("b downloaded %d: %+v", res2.Downloaded, res2)
	}
	fileEq(t, filepath.Join(b.root, "docs", "a.txt"), filepath.Join(a.root, "docs", "a.txt"))
}

func scanPersist(t *testing.T, p *peer) {
	t.Helper()
	ix, ledger, err := loadOrCreateSnapshot(p)
	if err != nil {
		t.Fatal(err)
	}
	sc := newScannerFor(p)
	fresh, _, err := sc.DetectChanges(ix)
	if err != nil {
		t.Fatal(err)
	}
	if err := persistSnapshot(p, fresh, ledger); err != nil {
		t.Fatal(err)
	}
}

func runSyncPair(t *testing.T, from, to *peer) (*Result, error) {
	t.Helper()
	scanPersist(t, from)
	scanPersist(t, to)
	ln := to.listen(t)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	responderDone := make(chan struct{})
	go func() {
		defer close(responderDone)
		c, err := ln.Accept(ctx)
		if err != nil {
			return
		}
		defer c.Close()
		_ = to.eng.Respond(ctx, c)
	}()
	conn, err := transport.Dial(ctx, from.ident, ln.Addr().String(), to.ident.ID,
		transport.Options{Allowlist: map[identity.PeerID]bool{to.ident.ID: true}})
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	res, _, err := from.eng.RunSession(ctx, conn, to.ident.ID)
	select {
	case <-responderDone:
	case <-time.After(5 * time.Second):
	}
	return res, err
}

func TestConflictNewerWins(t *testing.T) {
	a, b := newPeer(t), newPeer(t)
	writeFile(t, a.root, "shared/c.txt", 200_000)
	if _, err := runSyncPair(t, a, b); err != nil { // both sides have it now
		t.Fatal(err)
	}
	scanPersist(t, a)
	scanPersist(t, b)
	if _, err := runSyncPair(t, b, a); err != nil { // b pulls; agreement established
		t.Fatal(err)
	}
	// Both modify differently; b's copy is newer.
	time.Sleep(10 * time.Millisecond)
	writeFile(t, a.root, "shared/c.txt", 100)
	time.Sleep(50 * time.Millisecond)
	writeFile(t, b.root, "shared/c.txt", 777)
	if _, err := runSyncPair(t, a, b); err != nil { // a pulls b's newer copy, preserving its own
		t.Fatal(err)
	}
	fileEq(t, filepath.Join(a.root, "shared", "c.txt"), filepath.Join(b.root, "shared", "c.txt"))
	data, _ := os.ReadFile(filepath.Join(a.root, "shared", "c.txt"))
	if len(data) != 777 {
		t.Fatalf("newer copy did not win: %d bytes", len(data))
	}
	matches, _ := filepath.Glob(filepath.Join(a.root, "shared", "c.txt.conflict-*"))
	if len(matches) == 0 {
		t.Fatal("losing copy not preserved")
	}
}

func TestInterruptedTransferRecovers(t *testing.T) {
	a, b := newPeer(t), newPeer(t)
	writeFile(t, b.root, "big.bin", 3_000_000)
	scanPersist(t, b)
	// Cancel the first session mid-flight.
	ln := b.listen(t)
	ctx, cancel := context.WithTimeout(context.Background(), 250*time.Millisecond)
	defer cancel()
	go func() {
		c, err := ln.Accept(ctx)
		if err != nil {
			return
		}
		_ = b.eng.Respond(ctx, c)
	}()
	conn, err := transport.Dial(ctx, a.ident, ln.Addr().String(), b.ident.ID,
		transport.Options{Allowlist: map[identity.PeerID]bool{b.ident.ID: true}})
	if err == nil {
		_, _, _ = a.eng.RunSession(ctx, conn, b.ident.ID)
		conn.Close()
	}
	had, _ := countBlocks(a)
	// Second session must complete; content-addressing skips fetched blocks.
	scanPersist(t, a)
	res, err := runSyncPair(t, a, b)
	if err != nil {
		t.Fatal(err)
	}
	if res.Downloaded != 1 {
		t.Fatalf("recovery session downloaded %d", res.Downloaded)
	}
	fileEq(t, filepath.Join(a.root, "big.bin"), filepath.Join(b.root, "big.bin"))
	now, _ := countBlocks(a)
	if now <= had && had > 0 {
		t.Fatalf("resume made no progress: %d -> %d", had, now)
	}
}

func countBlocks(p *peer) (int, error) {
	ix, _, err := loadOrCreateSnapshot(p)
	if err != nil {
		return 0, err
	}
	n := 0
	for _, f := range ix.Files {
		n += len(f.Blocks)
	}
	return n, nil
}

func TestMissingBlockFailsCleanly(t *testing.T) {
	a, b := newPeer(t), newPeer(t)
	writeFile(t, b.root, "gone.bin", 100_000)
	scanPersist(t, b)
	// Sabotage: corrupt bytes inside one block of b's source file, so both
	// the store and the read-from-file fallback fail verification.
	ix, _, _ := loadOrCreateSnapshot(b)
	corrupted := false
	for _, f := range ix.Files {
		if len(f.Blocks) > 2 {
			abs := filepath.Join(b.root, filepath.FromSlash(f.Path))
			d, _ := os.ReadFile(abs)
			var off int64
			for _, pb := range f.Blocks {
				if pb.Index == 1 {
					break
				}
				off += pb.Size
			}
			d[off] ^= 0xff
			os.WriteFile(abs, d, 0o644)
			corrupted = true
			break
		}
	}
	if !corrupted {
		t.Skip("file too small to corrupt a middle block")
	}
	_, err := runSyncPair(t, a, b)
	if err == nil {
		t.Fatal("corrupted block not detected")
	}
}
