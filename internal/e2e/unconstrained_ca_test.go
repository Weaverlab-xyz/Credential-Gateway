package e2e

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"github.com/Weaverlab-xyz/Credential-Gateway/internal/mitm"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// makeUnconstrainedCA writes a CA that may sign anything, like an operator's own internal CA.
func makeUnconstrainedCA(t *testing.T, dir string) (certPath, keyPath string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "unconstrained test CA"},
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	kb, _ := x509.MarshalECPrivateKey(key)
	certPath, keyPath = filepath.Join(dir, "ca.crt"), filepath.Join(dir, "ca.key")
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kb}), 0o600); err != nil {
		t.Fatal(err)
	}
	return certPath, keyPath
}

// Hosts reached by address are allowed only when the operator lists the address.
func TestGeneratedCAPermitsOnlyListedAddresses(t *testing.T) {
	certPEM, keyPEM, err := mitm.Generate([]string{"example.test", "10.1.2.0/24"}, 30)
	if err != nil {
		t.Fatal(err)
	}
	cp, kp, _ := mitm.WriteFiles(t.TempDir(), certPEM, keyPEM)
	ca, err := mitm.Load(cp, kp)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(certPEM)
	verifies := func(host string) bool {
		lc, err := ca.Leaf(host)
		if err != nil {
			return false
		}
		_, err = lc.Leaf.Verify(x509.VerifyOptions{Roots: pool, DNSName: host, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}})
		return err == nil
	}
	if !verifies("10.1.2.7") {
		t.Error("an address inside a permitted range should verify")
	}
	if verifies("10.9.9.9") {
		t.Error("an address outside the permitted ranges must not verify")
	}
	if !verifies("example.test") || verifies("evil.com") {
		t.Error("DNS constraints must still hold")
	}
}
