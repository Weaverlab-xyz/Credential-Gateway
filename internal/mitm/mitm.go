// Package mitm lets the proxy terminate CONNECT tunnels for hosts that have a
// connector, so credentials can be injected into HTTPS requests from clients
// that insist on CONNECT. The CA comes from files supplied by the customer
// (the gateway never creates or stores one); leaf certificates are short-lived,
// kept in memory, and issued only for hosts the caller already vetted.
package mitm

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"strings"
	"sync"
	"time"
)

const leafLifetime = 24 * time.Hour

type CA struct {
	cert *x509.Certificate
	key  crypto.Signer

	mu    sync.Mutex
	cache map[string]*tls.Certificate
}

// Load reads a CA certificate and private key (PEM) and checks they can sign.
func Load(certFile, keyFile string) (*CA, error) {
	pair, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, fmt.Errorf("load proxy CA: %w", err)
	}
	cert, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return nil, err
	}
	if !cert.IsCA || cert.KeyUsage&x509.KeyUsageCertSign == 0 {
		return nil, fmt.Errorf("proxy CA %s is not a CA certificate allowed to sign certificates", certFile)
	}
	if time.Now().After(cert.NotAfter) {
		return nil, fmt.Errorf("proxy CA %s expired on %s", certFile, cert.NotAfter.Format(time.DateOnly))
	}
	signer, ok := pair.PrivateKey.(crypto.Signer)
	if !ok {
		return nil, fmt.Errorf("proxy CA key is not a signing key")
	}
	return &CA{cert: cert, key: signer, cache: map[string]*tls.Certificate{}}, nil
}

// CertPEM returns the CA certificate so admins can distribute it to clients.
func (c *CA) CertPEM() []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.cert.Raw})
}

// Leaf returns a cached or newly issued certificate valid only for host
// (a DNS name or an IP address; any port must already be stripped).
func (c *CA) Leaf(host string) (*tls.Certificate, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if lc := c.cache[host]; lc != nil && lc.Leaf != nil && time.Now().Before(lc.Leaf.NotAfter.Add(-time.Hour)) {
		return lc, nil
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	now := time.Now()
	tpl := &x509.Certificate{
		SerialNumber: serial, Subject: pkix.Name{CommonName: host},
		NotBefore: now.Add(-5 * time.Minute), NotAfter: now.Add(leafLifetime),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	if ip := net.ParseIP(host); ip != nil {
		tpl.IPAddresses = []net.IP{ip}
	} else {
		tpl.DNSNames = []string{host}
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, c.cert, &key.PublicKey, c.key)
	if err != nil {
		return nil, err
	}
	leaf, _ := x509.ParseCertificate(der)
	lc := &tls.Certificate{Certificate: [][]byte{der, c.cert.Raw}, PrivateKey: key, Leaf: leaf}
	c.cache[host] = lc
	return lc, nil
}

// TLSConfig serves the certificate for exactly host. A client that asks for a
// different name (SNI) is refused, so a tunnel authorized for one host can
// never be used to impersonate another.
func (c *CA) TLSConfig(host string) *tls.Config {
	return &tls.Config{
		MinVersion: tls.VersionTLS12,
		NextProtos: []string{"http/1.1"},
		GetCertificate: func(h *tls.ClientHelloInfo) (*tls.Certificate, error) {
			if h.ServerName != "" && !strings.EqualFold(h.ServerName, host) {
				return nil, fmt.Errorf("SNI %q does not match tunnel host", h.ServerName)
			}
			return c.Leaf(host)
		},
	}
}

// Generate creates a CA for labs and pilots. permit lists the DNS domains the CA
// may ever issue for (X.509 name constraints, enforced by clients), which caps
// the damage if the key leaks. "*.example.com" is treated as "example.com".
func Generate(permit []string, days int) (certPEM, keyPEM []byte, err error) {
	if len(permit) == 0 {
		return nil, nil, fmt.Errorf("at least one permitted domain is required")
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	var domains []string
	for _, p := range permit {
		domains = append(domains, strings.TrimPrefix(strings.TrimSpace(p), "*."))
	}
	now := time.Now()
	tpl := &x509.Certificate{
		SerialNumber: serial, Subject: pkix.Name{CommonName: "Credential Gateway proxy CA", Organization: []string{"Credential Gateway"}},
		NotBefore: now.Add(-5 * time.Minute), NotAfter: now.AddDate(0, 0, days),
		IsCA: true, BasicConstraintsValid: true, MaxPathLen: 0, MaxPathLenZero: true,
		KeyUsage:                    x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		PermittedDNSDomainsCritical: true, PermittedDNSDomains: domains,
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		return nil, nil, err
	}
	kb, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kb}), nil
}

// WriteFiles writes ca.crt (0644) and ca.key (0600) into dir, refusing to overwrite.
func WriteFiles(dir string, certPEM, keyPEM []byte) (certPath, keyPath string, err error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", "", err
	}
	certPath, keyPath = dir+string(os.PathSeparator)+"ca.crt", dir+string(os.PathSeparator)+"ca.key"
	for _, p := range []string{certPath, keyPath} {
		if _, err := os.Stat(p); err == nil {
			return "", "", fmt.Errorf("%s already exists; refusing to overwrite", p)
		}
	}
	if err := os.WriteFile(keyPath, keyPEM, 0o600); err != nil {
		return "", "", err
	}
	return certPath, keyPath, os.WriteFile(certPath, certPEM, 0o644) //nolint:gosec // ca.crt is the public certificate clients must read
}
