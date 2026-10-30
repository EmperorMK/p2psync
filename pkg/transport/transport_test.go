package transport

import (
	"context"
	"testing"
	"time"

	"gitlab.com/emperormk01/p2psync/pkg/identity"
	"gitlab.com/emperormk01/p2psync/pkg/wire"
)

func startPair(t *testing.T, allowA bool) (*identity.Identity, *identity.Identity, *Listener) {
	t.Helper()
	dirA, dirB := t.TempDir(), t.TempDir()
	a, _ := identity.LoadOrCreate(dirA)
	b, _ := identity.LoadOrCreate(dirB)
	bAllow := map[identity.PeerID]bool{}
	if allowA {
		bAllow[a.ID] = true
	}
	ln, err := NewListener(b, "127.0.0.1:0", Options{Allowlist: bAllow})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	return a, b, ln
}

func TestHandshakeAndMessage(t *testing.T) {
	a, b, ln := startPair(t, true)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	go func() {
		c, err := ln.Accept(ctx)
		if err != nil {
			return
		}
		c.Send(wire.TypeHello, 0, wire.Hello{NodeID: string(b.ID), ProtoVer: 1})
		c.Close()
	}()
	c, err := Dial(ctx, a, ln.Addr().String(), b.ID, Options{Allowlist: map[identity.PeerID]bool{b.ID: true}})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if c.PeerID != b.ID {
		t.Fatalf("peer id %s", c.PeerID)
	}
	fr, err := c.Recv()
	if err != nil || fr.Type != wire.TypeHello {
		t.Fatalf("recv: %v", err)
	}
}

func TestAllowlistRejectsStranger(t *testing.T) {
	a, b, ln := startPair(t, false) // b allows nobody
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	go func() {
		_, _ = ln.Accept(ctx)
	}()
	// The stranger's TLS layer completes, but the server refuses it: the
	// initiator sees the ERROR frame or a closed connection on first read.
	c, err := Dial(ctx, a, ln.Addr().String(), b.ID, Options{Allowlist: map[identity.PeerID]bool{b.ID: true}})
	if err != nil {
		return // rejected at dial time: fine
	}
	defer c.Close()
	c.Conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	fr, rerr := c.Recv()
	if rerr == nil && fr.Type != wire.TypeError {
		t.Fatalf("stranger served a real frame (type %d)", fr.Type)
	}
}
