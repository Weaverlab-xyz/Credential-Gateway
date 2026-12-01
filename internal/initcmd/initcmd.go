// Package initcmd implements `ccgateway init`: it scaffolds a folder that is ready
// to run, so first-time setup is one command followed by the web console.
package initcmd

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Options controls what init creates.
type Options struct {
	Dir        string   // target folder (created if missing)
	AdminPort  int      // console, default 9443
	CCPPort    int      // CCP endpoint, default 8443; 0 disables
	ProxyPort  int      // injecting proxy, default 3128; 0 disables
	Hostnames  []string // extra names/IPs for the TLS certificate (localhost, 127.0.0.1 and ::1 are always included)
	Force      bool     // overwrite an existing config.yaml
	CertDays   int      // certificate lifetime, default 365
	ListenHost string   // address to bind, default 127.0.0.1
}

// Result lists what was created.
type Result struct {
	Dir, Config, TokenFile, CertFile, KeyFile string
	AdminURL                                  string
	CertNames                                 []string
}

func (o *Options) defaults() {
	if o.Dir == "" {
		o.Dir = "ccgateway-config"
	}
	if o.AdminPort == 0 {
		o.AdminPort = 9443
	}
	if o.CertDays == 0 {
		o.CertDays = 365
	}
	if o.ListenHost == "" {
		o.ListenHost = "127.0.0.1"
	}
}

// Run creates the folder. It refuses to touch an existing config.yaml unless Force is set,
// and never overwrites an existing token or certificate (so re-running init is safe).
func Run(o Options) (*Result, error) {
	o.defaults()
	dir, err := filepath.Abs(o.Dir)
	if err != nil {
		return nil, err
	}
	cfgPath := filepath.Join(dir, "config.yaml")
	if _, err := os.Stat(cfgPath); err == nil && !o.Force {
		return nil, fmt.Errorf("%s already exists; use -force to overwrite it (your token and certificate are kept)", cfgPath)
	}
	for _, d := range []string{dir, filepath.Join(dir, "certs"), filepath.Join(dir, "connectors")} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return nil, err
		}
	}
	r := &Result{Dir: dir, Config: cfgPath, TokenFile: filepath.Join(dir, "admin.token"),
		CertFile: filepath.Join(dir, "certs", "server.crt"), KeyFile: filepath.Join(dir, "certs", "server.key")}

	if _, err := os.Stat(r.TokenFile); err != nil { // keep an existing token
		tok, err := randomToken()
		if err != nil {
			return nil, err
		}
		if err := os.WriteFile(r.TokenFile, []byte(tok), 0o600); err != nil {
			return nil, err
		}
	}
	if _, err := os.Stat(r.CertFile); err != nil { // keep an existing certificate
		names := certNames(o.Hostnames)
		certPEM, keyPEM, err := selfSigned(names, o.CertDays)
		if err != nil {
			return nil, err
		}
		if err := os.WriteFile(r.KeyFile, keyPEM, 0o600); err != nil {
			return nil, err
		}
		if err := os.WriteFile(r.CertFile, certPEM, 0o644); err != nil { //nolint:gosec // public certificate
			return nil, err
		}
		r.CertNames = names
	}
	if err := os.WriteFile(cfgPath, []byte(configText(o)), 0o600); err != nil {
		return nil, err
	}
	r.AdminURL = fmt.Sprintf("https://localhost:%d", o.AdminPort)
	return r, nil
}

func randomToken() (string, error) {
	b := make([]byte, 24)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// certNames returns the DNS names / IPs for the self-signed certificate.
func certNames(extra []string) []string {
	names := []string{"localhost", "127.0.0.1", "::1"}
	if h, err := os.Hostname(); err == nil && h != "" {
		names = append(names, strings.ToLower(h))
	}
	seen := map[string]bool{}
	var out []string
	for _, n := range append(names, extra...) {
		if n = strings.TrimSpace(n); n != "" && !seen[n] {
			seen[n] = true
			out = append(out, n)
		}
	}
	return out
}

func selfSigned(names []string, days int) (certPEM, keyPEM []byte, err error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	if err != nil {
		return nil, nil, err
	}
	now := time.Now()
	tpl := &x509.Certificate{
		SerialNumber: serial, Subject: pkix.Name{CommonName: "Credential Gateway (self-signed)", Organization: []string{"Credential Gateway"}},
		NotBefore: now.Add(-5 * time.Minute), NotAfter: now.AddDate(0, 0, days),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	for _, n := range names {
		if ip := net.ParseIP(n); ip != nil {
			tpl.IPAddresses = append(tpl.IPAddresses, ip)
		} else {
			tpl.DNSNames = append(tpl.DNSNames, n)
		}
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

func configText(o Options) string {
	var b strings.Builder
	b.WriteString("# Credential Gateway: generated by `ccgateway init`.\n")
	b.WriteString("# Relative paths are relative to this file's folder. Docs: docs/getting-started.md\n")
	b.WriteString("#\n")
	b.WriteString("# You normally do NOT edit the safes, connectors or callers below by hand:\n")
	b.WriteString("# use the web console, which writes them here (keeping your comments).\n\n")
	b.WriteString("audit_file: ./audit.jsonl          # tamper-evident log; verify with: ccgateway -verify-audit audit.jsonl\n")
	b.WriteString("connectors_dir: ./connectors\n\n")
	fmt.Fprintf(&b, "# Web console: sign in with the token in admin.token (or set up SSO, see the admin guide).\nadmin:\n  listen: %s:%d\n  tls_cert: ./certs/server.crt\n  tls_key: ./certs/server.key\n  token_file: ./admin.token\n\n", o.ListenHost, o.AdminPort)
	if o.ProxyPort != 0 {
		fmt.Fprintf(&b, "# Injecting proxy: applications use this as their HTTP proxy.\nproxy:\n  listen: %s:%d\n\n", o.ListenHost, o.ProxyPort)
	}
	if o.CCPPort != 0 {
		fmt.Fprintf(&b, "# CCP-compatible endpoint for applications that already speak the CCP API.\nccp:\n  listen: %s:%d\n  tls_cert: ./certs/server.crt\n  tls_key: ./certs/server.key\n\n", o.ListenHost, o.CCPPort)
	}
	b.WriteString("# Safes (Workload Credentials, Password Safe, Secrets Safe), callers and CCP accounts are\n")
	b.WriteString("# added in the console. Credentials are never typed there: you give the NAME of an environment\n")
	b.WriteString("# variable or the PATH of a file.\nproviders: []\ncallers: []\n")
	return b.String()
}
