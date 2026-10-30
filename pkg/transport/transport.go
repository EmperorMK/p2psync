// Package transport provides the encrypted, mutually-authenticated peer
// connection: TLS 1.3 over TCP with self-signed identity certificates.
// Identity verification hashes the peer's raw Ed25519 key and compares the
// result to the expected PeerID; the certificate chain itself is never
// trusted, which is what makes key-based identity work.
package transport

import (
	"bufio"
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"sync"
	"time"

	"gitlab.com/emperormk01/p2psync/pkg/identity"
	"gitlab.com/emperormk01/p2psync/pkg/wire"
)

// Conn is an established, authenticated peer connection. Send is safe for
// concurrent use; Recv must be owned by a single reader goroutine at a time.
type Conn struct {
	Conn   net.Conn
	Reader *bufio.Reader
	PeerID identity.PeerID
	sendMu sync.Mutex
}

// Options control handshake behavior.
type Options struct {
	Allowlist      map[identity.PeerID]bool // empty + OpenMode=false => reject all unknowns
	OpenMode       bool                     // accept any peer that presents a valid identity cert
	HandshakeLimit time.Duration
}

// Listener accepts and verifies inbound peer connections.
type Listener struct {
	ln   net.Listener
	tls  *tls.Config
	opts Options
}

// NewListener starts a TLS listener bound to addr.
func NewListener(id *identity.Identity, addr string, opts Options) (*Listener, error) {
	cfg := &tls.Config{
		Certificates: []tls.Certificate{id.TLSCert()},
		ClientAuth:   tls.RequireAnyClientCert,
		MinVersion:   tls.VersionTLS13,
	}
	ln, err := tls.Listen("tcp", addr, cfg)
	if err != nil {
		return nil, fmt.Errorf("transport: listen %s: %w", addr, err)
	}
	return &Listener{ln: ln, tls: cfg, opts: opts}, nil
}

// Addr returns the bound address (useful when binding :0 in tests).
func (l *Listener) Addr() net.Addr { return l.ln.Addr() }

// Close stops the listener.
func (l *Listener) Close() error { return l.ln.Close() }

// Accept blocks for the next verified peer connection.
func (l *Listener) Accept(ctx context.Context) (*Conn, error) {
	base, ok := l.ln.(interface{ Accept() (net.Conn, error) })
	if !ok {
		return nil, fmt.Errorf("transport: listener does not support Accept")
	}
	type res struct {
		c   net.Conn
		err error
	}
	ch := make(chan res, 1)
	go func() {
		c, err := base.Accept()
		ch <- res{c, err}
	}()
	var raw net.Conn
	select {
	case r := <-ch:
		if r.err != nil {
			return nil, r.err
		}
		raw = r.c
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	tc, ok := raw.(*tls.Conn)
	if !ok {
		raw.Close()
		return nil, fmt.Errorf("transport: non-TLS conn")
	}
	hsCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	if err := tc.HandshakeContext(hsCtx); err != nil {
		raw.Close()
		return nil, fmt.Errorf("transport: inbound tls handshake: %w", err)
	}
	c, err := handshake(tc, l.opts)
	if err != nil {
		raw.Close()
		return nil, err
	}
	return c, nil
}

// Dial connects to addr and verifies the remote matches expectedID.
// expectedID may be empty only in OpenMode.
func Dial(ctx context.Context, id *identity.Identity, addr string, expectedID identity.PeerID, opts Options) (*Conn, error) {
	cfg := &tls.Config{
		Certificates: []tls.Certificate{id.TLSCert()},
		MinVersion:   tls.VersionTLS13,
		InsecureSkipVerify: true, // identity is verified below from the raw key
		ServerName:         string(expectedID),
	}
	var d net.Dialer
	raw, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("transport: dial %s: %w", addr, err)
	}
	tc := tls.Client(raw, cfg)
	if err := tc.HandshakeContext(ctx); err != nil {
		raw.Close()
		return nil, fmt.Errorf("transport: tls handshake: %w", err)
	}
	c, err := handshake(tc, opts)
	if err != nil {
		raw.Close()
		return nil, err
	}
	if expectedID != "" && c.PeerID != expectedID {
		c.Conn.Close()
		return nil, fmt.Errorf("transport: peer presented %s, expected %s", c.PeerID, expectedID)
	}
	return c, nil
}

func handshake(tc *tls.Conn, opts Options) (*Conn, error) {
	limit := opts.HandshakeLimit
	if limit == 0 {
		limit = 10 * time.Second
	}
	_ = limit
	state := tc.ConnectionState()
	if len(state.PeerCertificates) == 0 {
		tc.Close()
		return nil, fmt.Errorf("transport: peer sent no certificate")
	}
	peerID, err := identity.PeerIDFromCert(state.PeerCertificates[0])
	if err != nil {
		tc.Close()
		return nil, err
	}
	if !opts.OpenMode && !opts.Allowlist[peerID] {
		// Tell the peer why, then close: the initiator discovers rejection on
		// its next read even though its TLS layer completed.
		if buf, err := wire.Encode(wire.TypeError, 0, wire.Error{Code: 403, Msg: "peer not in allowlist"}); err == nil {
			tc.SetWriteDeadline(time.Now().Add(2 * time.Second))
			_, _ = tc.Write(buf)
		}
		tc.Close()
		return nil, fmt.Errorf("transport: peer %s not in allowlist", peerID)
	}
	c := &Conn{Conn: tc, Reader: bufio.NewReaderSize(tc, 64<<10), PeerID: peerID}
	return c, nil
}

// Send writes one encoded frame (concurrent-safe).
func (c *Conn) Send(typ, flags uint16, v any) error {
	buf, err := wire.Encode(typ, flags, v)
	if err != nil {
		return err
	}
	c.sendMu.Lock()
	defer c.sendMu.Unlock()
	_, err = c.Conn.Write(buf)
	return err
}

// Recv reads one frame with the control-frame cap.
func (c *Conn) Recv() (*wire.Frame, error) {
	return wire.ReadFrame(c.Reader, wire.MaxControlFrame)
}

// RecvChunk reads a frame allowing the larger chunk cap.
func (c *Conn) RecvChunk() (*wire.Frame, error) {
	return wire.ReadFrame(c.Reader, wire.MaxChunkFrame)
}

// Close closes the underlying connection.
func (c *Conn) Close() error { return c.Conn.Close() }
