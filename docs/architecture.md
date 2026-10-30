# P2P File Synchronization Engine — Architecture & Protocol Specification

Project: **p2psync** — a decentralized, headless peer-to-peer file synchronization engine written in Go.

## 1. Goals and non-goals

Goals: reliable direct device-to-device file sync; integrity-verified, resumable, parallel chunk transfers; explicit conflict detection and resolution; encrypted authenticated transport; CLI, daemon, reusable library, machine-readable status, structured logs, optional REST API.

Non-goals: no web dashboard, no desktop app, no frontend; no cloud relay; no real-time inotify watchers in v1 (poll-based change detection; watcher hook is a future milestone).

Reference designs studied: Syncthing (BEP over encrypted transport, block-level delta sync, version-vector conflict handling, allowlist trust model) and BitTorrent (content-addressed pieces, per-piece hash verification, parallel piece fetching, resumability via piece bitfields). p2psync adopts Syncthing's trust/identity model and BitTorrent's chunk economics.

## 2. Consistency model

Per-file, event-free eventual consistency:

- A **file version** is identified by its content root hash (`FileHash`), a deterministic digest over its ordered block hashes plus metadata. Content-addressed storage means a version is immutable once written.
- Each peer keeps a **sync ledger**: for every path, the file hash last *jointly agreed* with each remote peer (`Agreed[peerID][path]`). This is the commit point of the protocol.
- A peer changes a file: local index says `Local.Hash != Agreed[hash]` → *locally divergent*. A remote's index says the same → *remotely divergent*. Both divergent with different hashes → **conflict**.
- Writes to the final tree are atomic: file assembled from verified blocks into a temp file, fsynced, then renamed over the target. Readers on a peer never observe a partially written file.
- The directory tree as a whole is eventually consistent; a file's blocks may land before the index update commits, which is safe because blocks are content-addressed and unreferenced until the index points at them.

### Conflict policies (per-folder config)

| Policy | Behavior on conflict |
|---|---|
| `newer-wins` (default) | The copy with the newer modification time becomes the target; the losing copy is preserved as `path.conflict-<peer>-<unixts>` unless `preserve` is disabled. |
| `rename-loser` | Both versions kept: incoming wins the canonical path, local version renamed aside. |
| `manual` | The path is reported in `status --json` under `conflicts`; no automatic write. |

Conflict detection uses the agreed-hash ledger, **not** wall clocks alone: a file both sides edited since the last joint agreement is a conflict even if mtimes lie. mtime is used only to rank the winner.

Deletes are tombstones (`Deleted=true` in the index). Delete vs. edit is a conflict handled by the same policies.

## 3. Identity and trust model

- Every peer has an Ed25519 identity key. `PeerID = hex(SHA-256(publicKey)[:16])`. Keys are stored PEM, `0600`, at `<root>/.p2psync/identity.key`; rotation is a manual re-introduction.
- TLS 1.3 with **mutual, self-signed certificates** derived from the identity key. The certificate carries the PeerID in its CommonName and a URI SAN `p2psync:<peerID>`.
- Handshake verification: both sides extract the PeerID from the peer certificate, hash the raw public key, and compare against (a) the address book when the allowlist is enabled, or (b) nothing (open mode) when explicitly configured. A mismatch aborts the connection before any application data.
- Verification is over the *raw* key, not the cert chain: self-signed chains are deliberately not trusted; identity IS the key.
- First-use introduction is out-of-band (an admin copies PeerIDs). This matches Syncthing's TOFU-plus-allowlist posture and avoids the web-of-truth problem.

## 4. Transport and protocol

Transport: TLS 1.3 over TCP (the `Transport` interface is QUIC-ready; QUIC is a drop-in later milestone — the protocol itself is stream-agnostic and multiplexed by opening parallel connections, mirroring BitTorrent's multiple connections per swarm).

Framing (big-endian):

```
[4 bytes length][2 bytes type][2 bytes flags][payload]
length caps: control frames 1 MiB, CHUNK frames 2 MiB.
```

Message types (JSON payloads):

| Type | Name | Payload | Direction |
|---|---|---|---|
| 1 | HELLO | `{nodeID, name, protoVer, rootID}` | both, first |
| 2 | INDEX | full file index of the shared root | both |
| 3 | WANT | `{hashes[]}` — request blocks | initiator |
| 4 | CHUNK | `{hash, index, data, checksum}` | responder |
| 5 | ACK | `{hashes[]}` — blocks verified and stored | initiator |
| 6 | PLAN | `{changes[]}` — the resolved change set | initiator |
| 7 | ERROR | `{code, msg}` | both, terminal |
| 8 | BYE | `{}` | both, terminal |

Session flow (initiator drives, responder mirrors its own divergence in the same session):

1. TLS handshake + HELLO exchange; identity check.
2. Both send INDEX. The engine computes divergence against the ledger (§2).
3. For every path needing transfer, the owner of the newer/agreed-winning side is the source. The initiator sends WANT for missing blocks; the responder serves CHUNKs read from its content store (re-hashing on read when the store was written by another process).
4. Every received block is hash-verified *before* being persisted. A mismatch is ERROR/terminal for that session and retried next session.
5. Apply locally (atomic write), append ACKs, update the ledger and index atomically.
6. BYE.

Parallelism: the initiator opens `max_parallel` (default 4) simultaneous transport connections and distributes WANT batches across worker goroutines; per-connection backpressure comes from TCP windows, plus the token-bucket throttle.

Resumability: the transfer plan (paths + outstanding block hashes) is persisted to `.p2psync/partial-<peerID>.json` before the first block and pruned on every ACK. A crashed session resumes by reloading the plan and skipping blocks already in the store — content addressing makes "already have it" trivially checkable.

### Malicious metadata validation

- Paths: rejected unless `filepath.Clean` is relative, no `..`, no absolute prefixes, no NUL, length ≤ 1024; deeply-symlinked escapes are impossible because symlinks are never followed during scan or apply.
- Index size caps: a peer may not announce more than `max_files` (default 100k) entries or more bytes per file than `max_file_size` (default 512 GiB); oversized indexes are rejected with ERROR.
- Block count sanity: `size` must equal the sum of block sizes exactly; a mismatch rejects the index.
- Chunk payloads are never written to their announced path — only through the atomic apply path after full verification.

## 5. Data models (abridged)

```
FileInfo{Path, Size, Mode, ModTime(unixNano), SymlinkTarget, Deleted,
         Blocks[]Block{Index, Hash(hex sha256), Size}, FileHash, Version(uint64)}
Index{RootID, GeneratedAt, Files[]FileInfo}
Ledger{Agreed[peerID] → {path → FileHash}}
Config{root, listen, name, discovery, peers[], chunkSize, maxParallel,
       bandwidthLimit, conflictPolicy, allowUnlisted, api{listen, enable}}
```

Change detection: periodic scan (default 30 s) compares the on-disk tree (size, mtime, mode, symlink target) against the in-memory index; changed files are re-hashed and re-blocked. Scans are incremental (skip subtrees whose dir mtime is unchanged).

## 6. Security model summary

Authenticated encrypted transport (mTLS, key-based identity), allowlist enforcement at handshake, content verification of every block, path traversal and symlink hardening, index/resource caps (file count, file size, index bytes), bandwidth throttling to protect the host, no shell-outs, no dynamic code loading, secrets only as `0600` key files.

## 7. Repository layout

```
cmd/p2psync          CLI + daemon entrypoint
pkg/identity         keys, PeerID, TLS cert material
pkg/chunk            block splitter + hashing
pkg/store            content-addressed block store
pkg/fsindex          scanner, index model, ledger, atomic JSON persistence
pkg/wire             framing + message codec
pkg/transport        mTLS listener/dialer, peer verification
pkg/discovery        LAN UDP multicast discovery + static peers
pkg/throttle         token-bucket bandwidth limiting
pkg/sync             engine: diff, plan, parallel transfer, apply, conflict, resume
pkg/api              optional REST status API
internal/config      config load/validate
docs/                architecture, protocol, runbooks
```

## 8. Testing strategy

Unit: identity round-trips; chunk split/verify; store immutability; scanner (symlinks, traversal, mode changes); wire codec round-trip + oversize rejection; throttle token math.
Integration (loopback TLS): 2-peer bidirectional convergence; 3-peer star convergence; conflict generation and policy enforcement; **interrupted transfer** (kill mid-session, resume completes without re-transferring completed blocks); **corrupted chunk** (flip a byte in transit → detected, session errors, retry succeeds); concurrent syncs with `-race`; partition test (peer unreachable → sync reports partial, later session completes).
Stress: large-file benchmark (256 MiB synthetic), throughput/latency/recovery benchmarks under `bench/`.

## 9. Milestones

1. Identity, chunking, store, index (M1) — done with unit tests.
2. Wire protocol + mTLS transport (M2).
3. Sync engine: diff/plan/apply/ledger (M3).
4. Parallel transfer, resume, throttle, discovery (M4).
5. CLI, daemon, status JSON, structured logs, REST API (M5).
6. Integration + stress tests, benchmarks, race hardening (M6).
7. Docs, packaging, QUIC option (M7).
