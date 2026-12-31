// Package spiffetest makes SPIFFE trust domains, SVIDs and bundles for tests.
package spiffetest

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net/url"
	"os"
	"path/filepath"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/spiffe/go-spiffe/v2/bundle/jwtbundle"
	"github.com/spiffe/go-spiffe/v2/bundle/spiffebundle"
	"github.com/spiffe/go-spiffe/v2/spiffeid"
)

// Domain is a trust domain with a CA and a JWT signing key.
type Domain struct {
	Name   string
	CA     *x509.Certificate
	caKey  *ecdsa.PrivateKey
	JWTKey *ecdsa.PrivateKey
	KeyID  string
}

// NewDomain makes a trust domain with a fresh CA and JWT key.
func NewDomain(t *testing.T, name string) *Domain {
	t.Helper()
	d := &Domain{Name: name, KeyID: "key-" + name}
	d.Rotate(t)
	return d
}

// Rotate replaces the CA and the JWT key, as a SPIRE server does when it rotates.
func (d *Domain) Rotate(t *testing.T) {
	t.Helper()
	var err error
	if d.caKey, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader); err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: "ca " + d.Name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		URIs: []*url.URL{{Scheme: "spiffe", Host: d.Name}},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &d.caKey.PublicKey, d.caKey)
	if err != nil {
		t.Fatal(err)
	}
	if d.CA, err = x509.ParseCertificate(der); err != nil {
		t.Fatal(err)
	}
	if d.JWTKey, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader); err != nil {
		t.Fatal(err)
	}
	d.KeyID = "key-" + d.Name + "-" + time.Now().Format("150405.000000")
}

// BundleJSON is the domain's bundle in the SPIFFE bundle (JWKS) format, as a bundle endpoint serves it.
func (d *Domain) BundleJSON(t *testing.T) []byte {
	t.Helper()
	td := spiffeid.RequireTrustDomainFromString(d.Name)
	b := spiffebundle.New(td)
	b.AddX509Authority(d.CA)
	if err := b.AddJWTAuthority(d.KeyID, crypto.PublicKey(&d.JWTKey.PublicKey)); err != nil {
		t.Fatal(err)
	}
	b.SetRefreshHint(time.Second)
	out, err := b.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// JWTBundleJSON is the domain's JWT authorities as a JWKS, the form the Workload API serves JWT bundles in.
func (d *Domain) JWTBundleJSON(t *testing.T) []byte {
	t.Helper()
	b := jwtbundle.New(spiffeid.RequireTrustDomainFromString(d.Name))
	if err := b.AddJWTAuthority(d.KeyID, crypto.PublicKey(&d.JWTKey.PublicKey)); err != nil {
		t.Fatal(err)
	}
	out, err := b.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// WriteBundle writes the bundle to a file in dir and returns its path.
func (d *Domain) WriteBundle(t *testing.T, dir string) string {
	t.Helper()
	p := filepath.Join(dir, d.Name+".bundle.json")
	if err := os.WriteFile(p, d.BundleJSON(t), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// SVID makes an X.509-SVID for spiffe://<domain><path>. Options adjust the certificate.
type Opt func(*x509.Certificate)

// Expired makes the certificate already expired.
func Expired(c *x509.Certificate) {
	c.NotBefore, c.NotAfter = time.Now().Add(-2*time.Hour), time.Now().Add(-time.Hour)
}

// IsCA makes the leaf a CA, which an SVID must never be.
func IsCA(c *x509.Certificate) { c.IsCA, c.KeyUsage = true, x509.KeyUsageCertSign }

// WithURI replaces the SPIFFE ID in the certificate (a URI such as spiffe://other.example/x).
func WithURI(s string) Opt {
	return func(c *x509.Certificate) {
		u, _ := url.Parse(s)
		c.URIs = []*url.URL{u}
	}
}

// SVID returns the leaf certificate and its key.
func (d *Domain) SVID(t *testing.T, path string, opts ...Opt) (*x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()), NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true, URIs: []*url.URL{{Scheme: "spiffe", Host: d.Name, Path: path}},
	}
	for _, o := range opts {
		o(tmpl)
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, d.CA, &key.PublicKey, d.caKey)
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return c, key
}

// PEM encodes a certificate.
func PEM(c *x509.Certificate) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})
}

// JWT makes a JWT-SVID for spiffe://<domain><path> with the given audience, valid for ttl (negative = expired).
func (d *Domain) JWT(t *testing.T, path string, aud []string, ttl time.Duration) string {
	t.Helper()
	sg, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: d.JWTKey}, (&jose.SignerOptions{}).WithType("JWT").WithHeader("kid", d.KeyID))
	if err != nil {
		t.Fatal(err)
	}
	s, err := jwt.Signed(sg).Claims(map[string]any{"sub": "spiffe://" + d.Name + path, "aud": aud, "exp": time.Now().Add(ttl).Unix(), "iat": time.Now().Add(-time.Minute).Unix()}).Serialize()
	if err != nil {
		t.Fatal(err)
	}
	return s
}
