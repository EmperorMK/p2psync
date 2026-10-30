# p2psync

A decentralized, headless peer-to-peer file synchronization engine in Go.
Peers sync a shared folder directly over authenticated, encrypted
connections with chunk-level integrity, resumable and parallel transfers,
and explicit conflict handling. No cloud, no dashboard, no frontend.

## Quick start

    go build ./cmd/p2psync
    ./p2psync init                      # creates ./.p2psync (identity + config)
    ./p2psync identity                  # prints this peer's PeerID
    ./p2psync peers add laptop <peerID> 192.168.1.20:42100
    ./p2psync serve                     # daemon: listener, discovery, periodic scan+sync
    ./p2psync sync laptop               # one manual sync session
    ./p2psync status --json             # machine-readable status

Config lives at `.p2psync/config.json`: root, listen address, chunk size,
max parallel transfers, bandwidth limit, conflict policy, peer list,
discovery, and the optional REST API (`/status`, `/peers`, `/healthz`).

## How it works

- Identity: Ed25519 key per peer; PeerID = hex(SHA-256(pubkey)[:16]).
  mTLS 1.3 with self-signed certs; the peer's raw key is hashed and compared
  to the allowlist, so a cert is never trusted on its own.
- Protocol: length-prefixed binary frames (HELLO, INDEX, WANT, CHUNK, ACK,
  PLAN, ERROR, BYE) over TCP+TLS. Every transferred block is SHA-256
  verified twice (per block and via the redundant checksum) before storage.
- Storage: content-addressed block store under `.p2psync/blobs/`. A block
  present is a verified block, which makes resumability free: a restarted
  session re-announces only what is missing.
- Sync state: a per-peer ledger of the last jointly agreed file hash per
  path. Divergence on both sides since the last agreement is a conflict;
  policies: `newer-wins` (default, loser kept as
  `path.conflict-<peer>-<ts>`), `rename-loser`, `manual`.
- Applies are atomic: temp file, fsync, rename.
- Change detection: periodic rescan by default; set `"watch": true` in the
  config for near-real-time inotify watching (stdlib syscall, zero deps),
  with a portable polling fallback when inotify is unavailable.
- Safety: path traversal rejection, symlinks never followed (dir links
  skipped, file links replicated as links), index size/entry caps,
  bandwidth throttling, no shell-outs.

Full architecture, protocol spec, consistency model, security model,
testing strategy and milestones: `docs/architecture.md`.

## Testing

    go test ./...          # unit + integration (loopback mTLS, 2-peer, conflicts,
                           # interrupted transfer, corrupted blocks, missing blocks)
    go test ./bench -bench . -benchtime 3x

Race-detector runs need a C toolchain (`CGO_ENABLED=1 gcc`) which this
build environment did not have; `go vet ./...` is clean and the test suite
is concurrency-heavy.

## QUIC transport

An optional QUIC (UDP) transport lives in `pkg/quictransport`, built behind
a build tag so the core stays dependency-free:

    go build -tags quic ./...

It uses the same identity model (self-signed certs verified by raw public
key hash) and produces `*transport.Conn` values the sync engine consumes
unchanged; the server side requests the client certificate explicitly,
which TLS 1.3 clients otherwise withhold.

## Status

M1-M6 complete (identity, chunking, store, index, wire, transport, sync
engine, parallel pipelined transfers, resume, throttle, discovery, CLI,
daemon, status JSON, REST API, tests, benchmarks) plus the multi-peer
star integration tests, the inotify watcher, and the tagged QUIC
transport. Remaining roadmap (delta compression, symlink apply, NAT
traversal) is tracked in docs/architecture.md §9.
