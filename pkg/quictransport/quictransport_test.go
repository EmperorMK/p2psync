//go:build quic

package quictransport

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"gitlab.com/emperormk01/p2psync/pkg/identity"
	"gitlab.com/emperormk01/p2psync/pkg/wire"
)

func TestQUICRoundTrip(t *testing.T) {
	dirA, dirB := t.TempDir(), t.TempDir()
	idA, err := identity.LoadOrCreate(filepath.Join(dirA, ".p2psync"))
	if err != nil {
		t.Fatal(err)
	}
	idB, err := identity.LoadOrCreate(filepath.Join(dirB, ".p2psync"))
	if err != nil {
		t.Fatal(err)
	}
	ln, err := NewListener(idB, "127.0.0.1:0", map[identity.PeerID]bool{idA.ID: true}, true)
	if err != nil {
		t.Skipf("QUIC unavailable here: %v", err)
	}
	defer ln.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	accErr := make(chan error, 1)
	go func() {
		c, err := ln.Accept(ctx)
		if err != nil {
			accErr <- err
			return
		}
		defer c.Close()
		fr, err := c.Recv()
		if err != nil {
			accErr <- err
			return
		}
		var msg map[string]string
		if err := wire.DecodeJSON(fr, &msg); err != nil {
			accErr <- err
			return
		}
		if msg["ping"] != "pong-test" {
			accErr <- errBadPayload
			return
		}
		accErr <- nil
	}()

	c, err := Dial(ctx, idA, ln.Addr().String(), idB.ID)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if err := c.Send(wire.TypeHello, 0, map[string]string{"ping": "pong-test"}); err != nil {
		t.Fatal(err)
	}
	if err := <-accErr; err != nil {
		t.Fatalf("server side: %v", err)
	}
}

var errBadPayload = os.ErrInvalid
