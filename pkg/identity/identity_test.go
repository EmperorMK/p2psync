package identity

import (
	"crypto/x509"
	"testing"
)

func TestLoadOrCreateDeterministic(t *testing.T) {
	dir := t.TempDir()
	id1, err := LoadOrCreate(dir)
	if err != nil {
		t.Fatal(err)
	}
	id2, err := LoadOrCreate(dir)
	if err != nil {
		t.Fatal(err)
	}
	if id1.ID != id2.ID {
		t.Fatalf("id changed across loads: %s vs %s", id1.ID, id2.ID)
	}
	if len(id1.ID) != 32 {
		t.Fatalf("peer id length %d", len(id1.ID))
	}
}

func TestPeerIDFromCert(t *testing.T) {
	dir := t.TempDir()
	id, err := LoadOrCreate(dir)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(id.TLSCert().Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	pid, err := PeerIDFromCert(cert)
	if err != nil {
		t.Fatal(err)
	}
	if pid != id.ID {
		t.Fatalf("cert-derived id %s != identity id %s", pid, id.ID)
	}
}
