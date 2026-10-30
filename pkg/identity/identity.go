// Package identity manages peer cryptographic identity: Ed25519 keys,
// PeerIDs (SHA-256 of the public key), and self-signed TLS certificates
// used for mutual authentication on every connection.
package identity

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// KeyFileName is the on-disk name of the identity key inside the meta dir.
const KeyFileName = "identity.key"

// PeerID is the canonical, human-copyable identity of a peer: hex(SHA-256(pubkey)[:16]).
type PeerID string

// Identity holds a peer's Ed25519 keypair and derived TLS material.
type Identity struct {
	mu      sync.Mutex
	Dir     string
	Priv    ed25519.PrivateKey
	Pub     ed25519.PublicKey
	ID      PeerID
	tlsCert tls.Certificate
}

// LoadOrCreate loads the identity key from dir (creating dir and key on first
// use). The key file is written 0600. The returned Identity is ready for TLS.
func LoadOrCreate(dir string) (*Identity, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("identity: mkdir %s: %w", dir, err)
	}
	keyPath := filepath.Join(dir, KeyFileName)
	id := &Identity{Dir: dir}
	if raw, err := os.ReadFile(keyPath); err == nil {
		block, _ := pem.Decode(raw)
		if block == nil || block.Type != "P2PSYNC ED25519 PRIVATE KEY" {
			return nil, errors.New("identity: malformed key file")
		}
		if len(block.Bytes) != ed25519.SeedSize {
			return nil, errors.New("identity: bad key length")
		}
		id.Priv = ed25519.NewKeyFromSeed(block.Bytes)
	} else if errors.Is(err, os.ErrNotExist) {
		_, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return nil, fmt.Errorf("identity: keygen: %w", err)
		}
		id.Priv = priv
		out := pem.EncodeToMemory(&pem.Block{Type: "P2PSYNC ED25519 PRIVATE KEY", Bytes: priv.Seed()})
		if err := os.WriteFile(keyPath, out, 0o600); err != nil {
			return nil, fmt.Errorf("identity: write key: %w", err)
		}
	} else {
		return nil, fmt.Errorf("identity: read key: %w", err)
	}

	id.Pub = id.Priv.Public().(ed25519.PublicKey)
	sum := sha256.Sum256(id.Pub)
	id.ID = PeerID(hex.EncodeToString(sum[:16]))

	cert, err := id.selfSignedCert()
	if err != nil {
		return nil, err
	}
	id.tlsCert = *cert
	return id, nil
}

// selfSignedCert derives a TLS certificate bound to the PeerID. Verification
// relies on the raw public key (see VerifyPeerID), not chain validation.
func (i *Identity) selfSignedCert() (*tls.Certificate, error) {
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, err
	}
	tmpl := x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: string(i.ID), Organization: []string{"p2psync"}},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().AddDate(10, 0, 0),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
		DNSNames:    []string{string(i.ID)},
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, i.Pub, i.Priv)
	if err != nil {
		return nil, fmt.Errorf("identity: create cert: %w", err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	return &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: i.Priv, Leaf: leaf}, nil
}

// TLSCert returns the identity's TLS certificate for listeners and dialers.
func (i *Identity) TLSCert() tls.Certificate {
	i.mu.Lock()
	defer i.mu.Unlock()
	return i.tlsCert
}


// PeerIDFromCert extracts and verifies the PeerID from a peer certificate by
// hashing its raw public key. The CommonName is never trusted on its own.
func PeerIDFromCert(cert *x509.Certificate) (PeerID, error) {
	edPub, ok := cert.PublicKey.(ed25519.PublicKey)
	if !ok {
		return "", errors.New("identity: peer cert is not Ed25519")
	}
	sum := sha256.Sum256(edPub)
	return PeerID(hex.EncodeToString(sum[:16])), nil
}
