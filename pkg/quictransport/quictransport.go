//go:build quic

// Package quictransport adds a QUIC (UDP) transport with the same peer
// verification model as the TCP transport: TLS 1.3 with self-signed
// certificates, where the peer's raw public key is hashed and matched
// against the expected PeerID. Build with: go build -tags quic ./...
package quictransport

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"time"

	"gitlab.com/emperormk01/p2psync/pkg/identity"
	"gitlab.com/emperormk01/p2psync/pkg/transport"
	"github.com/quic-go/quic-go"
)

// tlsConfig builds the QUIC-side TLS config: our self-signed certificate,
// no CA trust, and a verification callback that hashes the peer's raw
// public key and compares it to expectedID.
func tlsConfig(id *identity.Identity, expectedID identity.PeerID, server bool) *tls.Config {
	cfg := &tls.Config{
		Certificates: []tls.Certificate{id.TLSCert()},
		NextProtos:   []string{"p2psync/1"},
		// The peer's certificate is self-signed by design; trust comes from
		// the raw public key hash, never from the chain.
		InsecureSkipVerify: true,
		// The server must ASK for the client certificate: TLS 1.3 clients
		// otherwise send none, and then the server cannot verify the peer.
		ClientAuth:         clientAuth(server),
		VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			if len(rawCerts) == 0 {
				return fmt.Errorf("quic: peer sent no certificate")
			}
			cert, err := x509.ParseCertificate(rawCerts[0])
			if err != nil {
				return fmt.Errorf("quic: parse peer cert: %w", err)
			}
			got, err := identity.PeerIDFromCert(cert)
			if err != nil {
				return fmt.Errorf("quic: derive peer id: %w", err)
			}
			if expectedID != "" && got != expectedID {
				return fmt.Errorf("quic: expected peer %s, got %s", expectedID, got)
			}
			return nil
		},
	}
	return cfg
}

func clientAuth(server bool) tls.ClientAuthType {
	if server {
		return tls.RequestClientCert
	}
	return tls.NoClientCert
}

// dialQUIC establishes a QUIC connection and opens one bidirectional stream
// that carries the sync protocol frames.
func dialQUIC(ctx context.Context, id *identity.Identity, addr string, expectedID identity.PeerID) (quic.Connection, error) {
	udpConn, err := net.ListenUDP("udp", nil)
	if err != nil {
		return nil, err
	}
	tr := &quic.Transport{Conn: udpConn}
	// The transport must outlive the connection; closing it here would tear
	// the session down as soon as Dial returns. The caller closes the conn.
	c, err := tr.Dial(ctx, mustResolve(addr), tlsConfig(id, expectedID, false), &quic.Config{
		HandshakeIdleTimeout: 10 * time.Second,
		MaxIdleTimeout:       2 * time.Minute,
	})
	if err != nil {
		return nil, err
	}
	return c, nil
}

func mustResolve(addr string) *net.UDPAddr {
	ua, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		panic(err) // callers pre-validate addresses from config
	}
	return ua
}

// Dial connects to a peer over QUIC and returns a transport.Conn compatible
// with the sync engine: the QUIC stream is a net.Conn, so the same frame
// codec runs on it unchanged.
func Dial(ctx context.Context, id *identity.Identity, addr string, expectedID identity.PeerID) (*transport.Conn, error) {
	qc, err := dialQUIC(ctx, id, addr, expectedID)
	if err != nil {
		return nil, err
	}
	stream, err := qc.OpenStreamSync(ctx)
	if err != nil {
		qc.CloseWithError(0, "dial: no stream")
		return nil, err
	}
	return &transport.Conn{
		Conn:   &streamConn{Stream: stream, qc: qc},
		Reader: bufio.NewReader(stream),
		PeerID: expectedID,
	}, nil
}

// Listener accepts QUIC peers. OpenMode controls the same allowlist
// semantics as the TCP transport: with it off, only peers in Allowlist are
// accepted; rejected peers get their stream closed.
type Listener struct {
	tr        *quic.Transport
	allow     map[identity.PeerID]bool
	open      bool
	inner     *quic.Listener
	tlsConfig *tls.Config
}

// NewListener starts a QUIC listener on the UDP address.
func NewListener(id *identity.Identity, addr string, allow map[identity.PeerID]bool, open bool) (*Listener, error) {
	udpConn, err := net.ListenUDP("udp", mustResolve(addr))
	if err != nil {
		return nil, err
	}
	tr := &quic.Transport{Conn: udpConn}
	cfg := tlsConfig(id, "", true) // server side: verify key hash format only
	inner, err := tr.Listen(cfg, &quic.Config{
		MaxIdleTimeout: 2 * time.Minute,
	})
	if err != nil {
		tr.Close()
		return nil, err
	}
	return &Listener{tr: tr, inner: inner, allow: allow, open: open, tlsConfig: cfg}, nil
}

// Addr returns the local UDP address.
func (l *Listener) Addr() net.Addr { return l.inner.Addr() }

// Close stops the listener.
func (l *Listener) Close() error {
	err := l.inner.Close()
	l.tr.Close()
	return err
}

// Accept blocks for the next verified peer connection.
func (l *Listener) Accept(ctx context.Context) (*transport.Conn, error) {
	for {
		qc, err := l.inner.Accept(ctx)
		if err != nil {
			return nil, err
		}
		peerID, perr := peerIDOf(qc)
		if perr != nil {
			qc.CloseWithError(1, "no peer identity")
			continue
		}
		if !l.open && !l.allow[peerID] {
			qc.CloseWithError(403, "peer not in allowlist")
			continue
		}
		stream, err := qc.AcceptStream(ctx)
		if err != nil {
			continue
		}
		return &transport.Conn{
			Conn:   &streamConn{Stream: stream, qc: qc},
			Reader: bufio.NewReader(stream),
			PeerID: peerID,
		}, nil
	}
}

func peerIDOf(qc quic.Connection) (identity.PeerID, error) {
	cs := qc.ConnectionState()
	if len(cs.TLS.PeerCertificates) == 0 {
		return "", fmt.Errorf("quic: no peer certificate")
	}
	return identity.PeerIDFromCert(cs.TLS.PeerCertificates[0])
}

// streamConn adapts a quic.Stream plus its connection into a net.Conn whose
// Close tears down the whole QUIC connection (the sync protocol uses one
// stream per session).
type streamConn struct {
	quic.Stream
	qc quic.Connection
}

func (s *streamConn) LocalAddr() net.Addr  { return s.qc.LocalAddr() }
func (s *streamConn) RemoteAddr() net.Addr { return s.qc.RemoteAddr() }
func (s *streamConn) Close() error {
	s.Stream.Close()
	return s.qc.CloseWithError(0, "session complete")
}
