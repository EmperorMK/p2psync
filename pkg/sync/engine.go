// Package sync implements the synchronization engine: index exchange,
// divergence computation against the per-peer ledger, change planning,
// parallel verified block transfer, atomic application, conflict resolution
// and interrupt-resilient resumability.
package sync

import (
	"bufio"
	"bytes"
	"io"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"

	"gitlab.com/emperormk01/p2psync/pkg/chunk"
	"gitlab.com/emperormk01/p2psync/pkg/fsindex"
	"gitlab.com/emperormk01/p2psync/pkg/identity"
	"gitlab.com/emperormk01/p2psync/pkg/store"
	"gitlab.com/emperormk01/p2psync/pkg/throttle"
	"gitlab.com/emperormk01/p2psync/pkg/transport"
	"gitlab.com/emperormk01/p2psync/pkg/wire"
)

// ConflictPolicy selects behavior when both peers diverged on one path.
type ConflictPolicy string

const (
	PolicyNewerWins   ConflictPolicy = "newer-wins"
	PolicyRenameLoser ConflictPolicy = "rename-loser"
	PolicyManual      ConflictPolicy = "manual"
)

// Change is one planned transfer.
type Change struct {
	Path       string        `json:"path"`
	Action     string        `json:"action"` // download | upload | delete | conflict
	FromHash   string        `json:"from_hash"`
	Conflict   bool          `json:"conflict,omitempty"` // this change resolves a conflict
	NeedBlocks []chunk.Block `json:"need_blocks,omitempty"`
}

// Result reports one session's outcome.
type Result struct {
	Peer       string   `json:"peer"`
	Downloaded int      `json:"downloaded_files"`
	Uploaded   int      `json:"uploaded_files"`
	BlocksRx   int      `json:"blocks_received"`
	BlocksTx   int      `json:"blocks_sent"`
	Conflicts  []string `json:"conflicts"`
	BytesRx    int64    `json:"bytes_received"`
	BytesTx    int64    `json:"bytes_sent"`
	DurationMS int64    `json:"duration_ms"`
}

// Snapshot is the post-session index+ledger state.
type Snapshot struct {
	Index  *fsindex.Index
	Ledger *fsindex.Ledger
}

// EngineConfig tunes one sync session.
type EngineConfig struct {
	Root        string
	MetaDir     string
	ChunkSize   int
	MaxParallel int
	Limiter     *throttle.Limiter
	Policy      ConflictPolicy
	Preserve    bool // keep the losing conflict copy as path.conflict-<peer>-<ts>
}

// Engine runs sync sessions for one shared root.
type Engine struct {
	Cfg        EngineConfig
	Ident      *identity.Identity
	Store      *store.Store
	blockIndex       map[string][]chunk.Block // fileHash -> announced block list
	pendingConflicts []fsindex.FileInfo
	mu               sync.Mutex
}

func (e *Engine) recordBlocks(fh string, blocks []chunk.Block) {
	e.mu.Lock()
	e.blockIndex[fh] = blocks
	e.mu.Unlock()
}

func (e *Engine) blocksFor(fh string) ([]chunk.Block, bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	b, ok := e.blockIndex[fh]
	return b, ok
}

// RunSession drives one full sync over an authenticated connection.
func (e *Engine) RunSession(ctx context.Context, conn *transport.Conn, peer identity.PeerID) (*Result, *Snapshot, error) {
	e.blockIndex = map[string][]chunk.Block{}
	start := time.Now()
	res := &Result{Peer: string(peer)}
	ix, ledger, err := fsindex.Load(e.Cfg.MetaDir)
	if err != nil {
		return nil, nil, err
	}
	if ix.Files == nil {
		sc := fsindex.NewScanner(e.Cfg.Root, e.Cfg.ChunkSize)
		ix, err = sc.Scan()
		if err != nil {
			return nil, nil, err
		}
	}
	if err := conn.Send(wire.TypeHello, 0, wire.Hello{NodeID: string(e.Ident.ID), Name: "p2psync", ProtoVer: wire.ProtocolVersion, RootID: ix.RootID}); err != nil {
		return nil, nil, err
	}
	fr, err := readMsg(ctx, conn, wire.TypeHello)
	if err != nil {
		return nil, nil, err
	}
	var hello wire.Hello
	if err := wire.DecodeJSON(fr, &hello); err != nil {
		return nil, nil, err
	}
	if hello.ProtoVer != wire.ProtocolVersion {
		return nil, nil, fmt.Errorf("sync: we speak v%d, peer speaks v%d", wire.ProtocolVersion, hello.ProtoVer)
	}

	if err := conn.Send(wire.TypeIndex, 0, ix); err != nil {
		return nil, nil, err
	}
	fr, err = readMsg(ctx, conn, wire.TypeIndex)
	if err != nil {
		return nil, nil, err
	}
	var remote fsindex.Index
	if err := wire.DecodeJSON(fr, &remote); err != nil {
		return nil, nil, err
	}
	if err := remote.Validate(); err != nil {
		_ = conn.Send(wire.TypeError, 0, wire.Error{Code: 400, Msg: err.Error()})
		return nil, nil, fmt.Errorf("sync: peer index rejected: %w", err)
	}

	plan, err := e.computePlan(ix, &remote, ledger, peer)
	if err != nil {
		return nil, nil, err
	}
	if err := conn.Send(wire.TypePlan, 0, plan); err != nil {
		return nil, nil, err
	}

	resumePath := filepath.Join(e.Cfg.MetaDir, "partial-"+string(peer)+".json")
	outstanding := loadOutstanding(resumePath)

	if err := e.pullBlocks(ctx, conn, plan, &outstanding, resumePath, res); err != nil {
		return nil, nil, err
	}
	_, conflicts, err := e.applyPlan(plan, ix, ledger, peer, res)
	if err != nil {
		return nil, nil, err
	}
	res.Conflicts = conflicts

	if err := fsindex.Persist(e.Cfg.MetaDir, ix, ledger); err != nil {
		return nil, nil, err
	}
	os.Remove(resumePath)

	if err := conn.Send(wire.TypeBye, 0, struct{}{}); err != nil {
		return nil, nil, err
	}
	_, _ = readMsg(ctx, conn, wire.TypeBye)

	res.DurationMS = time.Since(start).Milliseconds()
	return res, &Snapshot{Index: ix, Ledger: ledger}, nil
}

// Respond runs the responder side of a session: it receives the initiator's
// HELLO/INDEX/PLAN, answers with its own index, then serves requested blocks
// until BYE. The daemon accept loop calls this for every inbound connection.
func (e *Engine) Respond(ctx context.Context, conn *transport.Conn) error {
	e.blockIndex = map[string][]chunk.Block{}
	ix, _, err := fsindex.Load(e.Cfg.MetaDir)
	if err != nil {
		return err
	}
	if ix.Files == nil {
		sc := fsindex.NewScanner(e.Cfg.Root, e.Cfg.ChunkSize)
		ix, err = sc.Scan()
		if err != nil {
			return err
		}
	}
	fr, err := readMsg(ctx, conn, wire.TypeHello)
	if err != nil {
		return err
	}
	var hello wire.Hello
	if err := wire.DecodeJSON(fr, &hello); err != nil {
		return err
	}
	if hello.ProtoVer != wire.ProtocolVersion {
		return fmt.Errorf("sync: we speak v%d, peer speaks v%d", wire.ProtocolVersion, hello.ProtoVer)
	}
	if err := conn.Send(wire.TypeHello, 0, wire.Hello{NodeID: string(e.Ident.ID), Name: "p2psync", ProtoVer: wire.ProtocolVersion, RootID: ix.RootID}); err != nil {
		return err
	}
	if err := conn.Send(wire.TypeIndex, 0, ix); err != nil {
		return err
	}
	_, err = readMsg(ctx, conn, wire.TypeIndex)
	if err != nil {
		return err
	}
	if _, err := readMsg(ctx, conn, wire.TypePlan); err != nil {
		return err
	}
	return e.serveWants(ctx, conn, nil, nil)
}

// computePlan diffs local vs remote vs ledger and plans the session.
func (e *Engine) computePlan(local *fsindex.Index, remote *fsindex.Index, ledger *fsindex.Ledger, peer identity.PeerID) ([]Change, error) {
	remoteByPath := map[string]fsindex.FileInfo{}
	for _, f := range remote.Files {
		remoteByPath[f.Path] = f
	}
	var plan []Change
	seen := map[string]bool{}
	for i := range local.Files {
		lf := local.Files[i]
		rf, rok := remoteByPath[lf.Path]
		seen[lf.Path] = true
		agreed := ledger.Get(string(peer), lf.Path)
		lDiverged := agreed != lf.FileHash
		switch {
		case rok && rf.Deleted && !lf.Deleted && agreed == lf.FileHash:
			plan = append(plan, Change{Path: lf.Path, Action: "delete"})
		case rok && !rf.Deleted && rf.FileHash == lf.FileHash:
			if lDiverged || agreed != rf.FileHash {
				ledger.Set(string(peer), lf.Path, lf.FileHash)
			}
		case rok && !rf.Deleted && rf.FileHash != lf.FileHash:
			onlyRemote := !lDiverged && agreed == rf.FileHash
			onlyLocal := lDiverged && agreed == lf.FileHash || !rok // never true here; kept for clarity
			_ = onlyLocal
			conflict := lDiverged && !onlyRemote
			switch {
			case onlyRemote:
				e.planDownload(&plan, rf)
			case !conflict:
				plan = append(plan, Change{Path: lf.Path, Action: "upload", FromHash: lf.FileHash})
			default:
				switch e.Cfg.Policy {
				case PolicyNewerWins:
					if lf.ModTime >= rf.ModTime {
						plan = append(plan, Change{Path: lf.Path, Action: "upload", FromHash: lf.FileHash, Conflict: true})
					} else {
						e.planDownload(&plan, rf)
						plan[len(plan)-1].Conflict = true
					}
				case PolicyRenameLoser:
					e.planDownload(&plan, rf)
					plan[len(plan)-1].Conflict = true
				case PolicyManual:
					plan = append(plan, Change{Path: lf.Path, Action: "conflict", FromHash: lf.FileHash})
				}
			}
		case rok && rf.Deleted && lf.Deleted:
			ledger.Set(string(peer), lf.Path, "")
		case !rok && !lf.Deleted:
			// The remote has never seen this path: we are the source.
			plan = append(plan, Change{Path: lf.Path, Action: "upload", FromHash: lf.FileHash})
		}
	}
	for _, rf := range remote.Files {
		if seen[rf.Path] {
			continue
		}
		if rf.Deleted {
			ledger.Set(string(peer), rf.Path, "")
			continue
		}
		e.planDownload(&plan, rf)
	}
	sort.Slice(plan, func(i, j int) bool { return plan[i].Path < plan[j].Path })
	return plan, nil
}

// planDownload appends a download change for remote file rf, carrying only
// blocks the store does not already hold.
func (e *Engine) planDownload(plan *[]Change, rf fsindex.FileInfo) {
	e.recordBlocks(rf.FileHash, rf.Blocks)
	need := missingBlocks(e.Store, rf.Blocks)
	*plan = append(*plan, Change{Path: rf.Path, Action: "download", FromHash: rf.FileHash, NeedBlocks: need})
}

func missingBlocks(s *store.Store, blocks []chunk.Block) []chunk.Block {
	var out []chunk.Block
	for _, b := range blocks {
		if !s.Has(b.Hash) {
			out = append(out, b)
		}
	}
	return out
}

// pullBlocks fetches every needed block: a single sender pipelines WANT
// requests while parallel workers verify, store and ACK the replies. The
// in-flight window is MaxParallel, which keeps a slow peer from stalling the
// stream and bounds memory.
func (e *Engine) pullBlocks(ctx context.Context, conn *transport.Conn, plan []Change, outstanding *map[string]bool, resumePath string, res *Result) error {
	need := map[string]chunk.Block{}
	for _, ch := range plan {
		for _, b := range ch.NeedBlocks {
			need[b.Hash] = b
		}
	}
	for h := range *outstanding {
		if e.Store.Has(h) {
			delete(need, h)
		}
	}
	if len(need) == 0 {
		return nil
	}
	hashes := make([]string, 0, len(need))
	for h := range need {
		hashes = append(hashes, h)
		(*outstanding)[h] = true
	}
	sort.Strings(hashes)
	saveOutstanding(resumePath, outstanding) // resumability point BEFORE first fetch

	workers := e.Cfg.MaxParallel
	if workers <= 0 {
		workers = 4
	}
	// Sender goroutine pipelines the wants.
	sendErr := make(chan error, 1)
	go func() {
		for _, h := range hashes {
			if err := conn.Send(wire.TypeWant, 0, wire.Want{Hashes: []string{h}}); err != nil {
				sendErr <- err
				return
			}
		}
		sendErr <- nil
	}()

	sem := make(chan struct{}, workers)
	errCh := make(chan error, len(hashes))
	var wg sync.WaitGroup
	for i := 0; i < len(hashes); i++ {
		fr, err := readChunkMsg(ctx, conn)
		if err != nil {
			wg.Wait()
			return err
		}
		var ck wire.Chunk
		if err := wire.DecodeJSON(fr, &ck); err != nil {
			wg.Wait()
			return err
		}
		wg.Add(1)
		sem <- struct{}{}
		go func(ck wire.Chunk) {
			defer wg.Done()
			defer func() { <-sem }()
			sum := chunk.HashBytes(ck.Data)
			if sum != ck.Hash || ck.Checksum != sum {
				errCh <- fmt.Errorf("sync: corrupted block %s (got %s) from peer", ck.Hash, sum)
				return
			}
			if _, err := e.Store.Put(ck.Data); err != nil {
				errCh <- err
				return
			}
			_ = conn.Send(wire.TypeAck, 0, wire.Want{Hashes: []string{ck.Hash}})
			e.mu.Lock()
			res.BlocksRx++
			res.BytesRx += int64(len(ck.Data))
			delete(*outstanding, ck.Hash)
			e.mu.Unlock()
		}(ck)
	}
	wg.Wait()
	if err := <-sendErr; err != nil {
		saveOutstanding(resumePath, outstanding)
		return err
	}
	select {
	case err := <-errCh:
		saveOutstanding(resumePath, outstanding)
		return err
	default:
	}
	return nil
}

// applyPlan materializes downloads, deletes and conflict renames on disk.
func (e *Engine) applyPlan(plan []Change, ix *fsindex.Index, ledger *fsindex.Ledger, peer identity.PeerID, res *Result) (int, []string, error) {
	localByPath := map[string]*fsindex.FileInfo{}
	for i := range ix.Files {
		localByPath[ix.Files[i].Path] = &ix.Files[i]
	}
	var conflicts []string
	applied := 0
	for _, ch := range plan {
		switch ch.Action {
		case "download":
			if ch.Conflict && e.Cfg.Preserve {
				if fi, ok := localByPath[ch.Path]; ok && !fi.Deleted {
					if err := e.preserveCopy(ch.Path, peer, fi); err != nil {
						return applied, conflicts, err
					}
				}
			}
			if err := e.materialize(ch.Path, ch.FromHash); err != nil {
				return applied, conflicts, fmt.Errorf("apply %s: %w", ch.Path, err)
			}
			nf, err := statFile(filepath.Join(e.Cfg.Root, filepath.FromSlash(ch.Path)), ch.Path, e.Cfg.ChunkSize)
			if err != nil {
				return applied, conflicts, err
			}
			nf.Version = 1
			if fi, ok := localByPath[ch.Path]; ok && !fi.Deleted {
				nf.Version = fi.Version + 1
				*fi = nf
			} else {
				ix.Files = append(ix.Files, nf)
			}
			ledger.Set(string(peer), ch.Path, ch.FromHash)
			res.Downloaded++
			applied++
		case "delete":
			p := filepath.Join(e.Cfg.Root, filepath.FromSlash(ch.Path))
			if err := os.Remove(p); err != nil && !os.IsNotExist(err) {
				return applied, conflicts, err
			}
			if fi, ok := localByPath[ch.Path]; ok {
				fi.Deleted = true
				fi.FileHash = ""
				fi.Blocks = nil
				fi.Version++
			}
			ledger.Set(string(peer), ch.Path, "")
			applied++
		case "upload":
			res.Uploaded++ // served from us; agreement lands next session
		case "conflict":
			conflicts = append(conflicts, ch.Path)
		}
	}
	return applied, conflicts, nil
}

func (e *Engine) preserveCopy(rel string, peer identity.PeerID, fi *fsindex.FileInfo) error {
	ts := time.Now().Unix()
	ext := fmt.Sprintf(".conflict-%s-%d", peer[:8], ts)
	src := filepath.Join(e.Cfg.Root, filepath.FromSlash(rel))
	dst := src + ext
	if err := os.Rename(src, dst); err != nil {
		return err
	}
	conflictRel := rel + ext
	data, err := os.ReadFile(dst)
	if err != nil {
		return err
	}
	blocks, _, err := chunk.Split(bytes.NewReader(data), e.Cfg.ChunkSize)
	if err != nil {
		return err
	}
	for _, b := range blocks {
		if !e.Store.Has(b.Hash) {
			if _, err := e.Store.Put(data); err != nil {
				return err
			}
		}
	}
	ixEntry := fsindex.FileInfo{
		Path: conflictRel, Size: fi.Size, Mode: fi.Mode, ModTime: fi.ModTime,
		Blocks: blocks, FileHash: chunk.FileHash(blocks, fi.Size), Version: fi.Version + 1,
	}
	// The caller owns ix; conflict entries are drained by the daemon after
	// the session and indexed on the next scan.
	e.mu.Lock()
	e.pendingConflicts = append(e.pendingConflicts, ixEntry)
	e.mu.Unlock()
	return nil
}

// DrainConflicts returns conflict copies queued during apply and resets.
func (e *Engine) DrainConflicts() []fsindex.FileInfo {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := e.pendingConflicts
	e.pendingConflicts = nil
	return out
}

// materialize writes the file at rel from stored blocks, atomically.
func (e *Engine) materialize(rel, fileHash string) error {
	if err := fsindex.ValidatePath(rel); err != nil {
		return err
	}
	blocks, ok := e.blocksFor(fileHash)
	if !ok {
		return fmt.Errorf("no announced block list for %s", fileHash)
	}
	dst := filepath.Join(e.Cfg.Root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
	tmp := dst + ".p2psync-tmp"
	out, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o644)
	if err != nil {
		return err
	}
	h := sha256.New()
	var written int64
	for _, b := range blocks {
		data, err := e.Store.Get(b.Hash)
		if err != nil {
			out.Close()
			os.Remove(tmp)
			return err
		}
		if chunk.HashBytes(data) != b.Hash {
			out.Close()
			os.Remove(tmp)
			return fmt.Errorf("block %s failed verification at apply time", b.Hash)
		}
		h.Write(data)
		if _, err := out.Write(data); err != nil {
			out.Close()
			os.Remove(tmp)
			return err
		}
		written += int64(len(data))
	}
	if err := out.Sync(); err != nil {
		out.Close()
		os.Remove(tmp)
		return err
	}
	out.Close()
	var total int64
	for _, b := range blocks {
		total += b.Size
	}
	if written != total {
		os.Remove(tmp)
		return fmt.Errorf("file %s wrote %d of %d bytes", rel, written, total)
	}
	if derived := chunk.FileHash(blocks, total); derived != fileHash {
		os.Remove(tmp)
		return fmt.Errorf("file %s failed final hash verification", rel)
	}
	os.Chmod(tmp, 0o644)
	return os.Rename(tmp, dst)
}

// statFile builds FileInfo from a just-written file on disk.
func statFile(abs, rel string, chunkSize int) (fsindex.FileInfo, error) {
	st, err := os.Lstat(abs)
	if err != nil {
		return fsindex.FileInfo{}, err
	}
	f, err := os.Open(abs)
	if err != nil {
		return fsindex.FileInfo{}, err
	}
	defer f.Close()
	blocks, _, err := chunk.Split(f, chunkSize)
	if err != nil {
		return fsindex.FileInfo{}, err
	}
	return fsindex.FileInfo{
		Path: rel, Size: st.Size(), Mode: uint32(st.Mode()), ModTime: st.ModTime().UnixNano(),
		Blocks: blocks, FileHash: chunk.FileHash(blocks, st.Size()),
	}, nil
}

// serveWants answers the peer's WANT frames with verified CHUNKs until BYE.
func (e *Engine) serveWants(ctx context.Context, conn *transport.Conn, blocksTx *int, bytesTx *int64) error {
	if blocksTx == nil {
		zero := 0
		blocksTx = &zero
	}
	if bytesTx == nil {
		zero64 := int64(0)
		bytesTx = &zero64
	}
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}
		conn.Conn.SetReadDeadline(time.Now().Add(60 * time.Second))
		fr, err := conn.Recv()
		if err != nil {
			return err
		}
		switch fr.Type {
		case wire.TypeWant:
			var w wire.Want
			if err := wire.DecodeJSON(fr, &w); err != nil {
				return err
			}
			for _, h := range w.Hashes {
				data, err := e.blockData(h)
				if err != nil {
					return fmt.Errorf("serve: missing block %s", h)
				}
				if err := e.Cfg.Limiter.Wait(ctx, len(data)); err != nil {
					return err
				}
				if err := conn.Send(wire.TypeChunk, 0, wire.Chunk{Hash: h, Data: data, Checksum: chunk.HashBytes(data)}); err != nil {
					return err
				}
				e.mu.Lock()
				*blocksTx++
				*bytesTx += int64(len(data))
				e.mu.Unlock()
			}
		case wire.TypeAck, wire.TypePlan, wire.TypeIndex:
			// responder-side bookkeeping simplified in v1
		case wire.TypeBye:
			_ = conn.Send(wire.TypeBye, 0, struct{}{})
			return nil
		default:
			return fmt.Errorf("serve: unexpected frame type %d", fr.Type)
		}
	}
}


// blockData returns a block's bytes: from the store when present, otherwise
// read from the local file that contains it (verified, then stored for reuse).
func (e *Engine) blockData(h string) ([]byte, error) {
	if data, err := e.Store.Get(h); err == nil {
		return data, nil
	}
	ix, _, err := fsindex.Load(e.Cfg.MetaDir)
	if err != nil {
		return nil, err
	}
	for _, f := range ix.Files {
		if f.Deleted {
			continue
		}
		for _, b := range f.Blocks {
			if b.Hash != h {
				continue
			}
			abs := filepath.Join(e.Cfg.Root, filepath.FromSlash(f.Path))
			fp, err := os.Open(abs)
			if err != nil {
				return nil, err
			}
			var off int64
			for _, pb := range f.Blocks {
				if pb.Index < b.Index {
					off += pb.Size
				}
			}
			if _, err := fp.Seek(off, io.SeekStart); err != nil {
				fp.Close()
				return nil, err
			}
			buf := make([]byte, b.Size)
			if _, err := io.ReadFull(fp, buf); err != nil {
				fp.Close()
				return nil, err
			}
			fp.Close()
			if chunk.HashBytes(buf) != h {
				return nil, fmt.Errorf("serve: local block %s failed verification", h)
			}
			_, _ = e.Store.Put(buf)
			return buf, nil
		}
	}
	return nil, fmt.Errorf("serve: missing block %s", h)
}

// --- helpers ---

func readMsg(ctx context.Context, conn *transport.Conn, want uint16) (*wire.Frame, error) {
	conn.Conn.SetReadDeadline(time.Now().Add(30 * time.Second))
	type res struct {
		fr  *wire.Frame
		err error
	}
	ch := make(chan res, 1)
	go func() {
		fr, err := conn.Recv()
		ch <- res{fr, err}
	}()
	select {
	case r := <-ch:
		if r.err != nil {
			return nil, r.err
		}
		if r.fr.Type == wire.TypeError {
			var e wire.Error
			_ = wire.DecodeJSON(r.fr, &e)
			return nil, fmt.Errorf("peer error %d: %s", e.Code, e.Msg)
		}
		if r.fr.Type != want {
			return nil, fmt.Errorf("wire: expected frame %d, got %d", want, r.fr.Type)
		}
		return r.fr, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func readChunkMsg(ctx context.Context, conn *transport.Conn) (*wire.Frame, error) {
	conn.Conn.SetReadDeadline(time.Now().Add(120 * time.Second))
	type res struct {
		fr  *wire.Frame
		err error
	}
	ch := make(chan res, 1)
	go func() {
		fr, err := conn.RecvChunk()
		ch <- res{fr, err}
	}()
	select {
	case r := <-ch:
		return r.fr, r.err
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// outstanding is the persisted resume state: blocks still to fetch.
type outstanding = map[string]bool

func loadOutstanding(path string) outstanding {
	m := outstanding{}
	data, err := os.ReadFile(path)
	if err == nil {
		_ = json.Unmarshal(data, &m)
	}
	return m
}

func saveOutstanding(path string, m *outstanding) {
	if m == nil {
		return
	}
	_ = fsindex.SaveJSON(path, m)
}

var _ = bufio.NewReaderSize
