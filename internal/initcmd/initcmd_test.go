package initcmd

import (
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/Weaverlab-xyz/Credential-Gateway/internal/app"
	"github.com/Weaverlab-xyz/Credential-Gateway/internal/audit"
	"github.com/Weaverlab-xyz/Credential-Gateway/internal/config"
)

func TestInitCreatesAConfigThatLoadsAndBuilds(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "gw")
	r, err := Run(Options{Dir: dir, ProxyPort: 3128, CCPPort: 8443})
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(r.Config)
	if err != nil {
		t.Fatalf("generated config is not valid: %v", err)
	}
	if cfg.Admin.Listen != "127.0.0.1:9443" || cfg.Proxy.Listen != "127.0.0.1:3128" || cfg.CCP.Listen != "127.0.0.1:8443" {
		t.Fatalf("listeners: %+v %+v %+v", cfg.Admin, cfg.Proxy, cfg.CCP)
	}
	// Everything must work relative to the folder: build the whole runtime from it.
	wd, _ := os.Getwd()
	defer os.Chdir(wd)
	if err := os.Chdir(dir); err != nil {
		t.Fatal(err)
	}
	al, _ := audit.Open("")
	a := &app.App{Path: r.Config, Audit: al}
	if err := a.Load(); err != nil {
		t.Fatalf("runtime build from generated config: %v", err)
	}
	a.Close()
}

func TestInitSecretsAreProtectedAndCertIsUsable(t *testing.T) {
	r, err := Run(Options{Dir: filepath.Join(t.TempDir(), "gw"), Hostnames: []string{"gateway.corp.example", "10.1.2.3"}})
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" { // Windows uses ACLs, not mode bits
		for _, p := range []string{r.TokenFile, r.KeyFile} {
			if fi, _ := os.Stat(p); fi.Mode().Perm()&0o077 != 0 {
				t.Fatalf("%s is accessible to other users: %v", p, fi.Mode().Perm())
			}
		}
	}
	tok, _ := os.ReadFile(r.TokenFile)
	if len(strings.TrimSpace(string(tok))) < 30 {
		t.Fatalf("admin token too short: %q", tok)
	}
	b, _ := os.ReadFile(r.CertFile)
	blk, _ := pem.Decode(b)
	cert, err := x509.ParseCertificate(blk.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"localhost", "gateway.corp.example"} {
		if err := cert.VerifyHostname(name); err != nil {
			t.Fatalf("certificate does not cover %s: %v", name, err)
		}
	}
	for _, ip := range []string{"127.0.0.1", "::1", "10.1.2.3"} {
		if err := cert.VerifyHostname(ip); err != nil {
			t.Fatalf("certificate does not cover %s: %v", ip, err)
		}
	}
	if cert.IsCA {
		t.Fatal("the self-signed server certificate must not be a CA")
	}
}

func TestInitIsSafeToRepeat(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "gw")
	r, err := Run(Options{Dir: dir})
	if err != nil {
		t.Fatal(err)
	}
	tok1, _ := os.ReadFile(r.TokenFile)
	crt1, _ := os.ReadFile(r.CertFile)

	if _, err := Run(Options{Dir: dir}); err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Fatalf("second run must refuse to overwrite the config, got %v", err)
	}
	if err := os.WriteFile(r.Config, []byte("# my edits\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Run(Options{Dir: dir}); err == nil {
		t.Fatal("must not clobber an edited config without -force")
	}
	if b, _ := os.ReadFile(r.Config); string(b) != "# my edits\n" {
		t.Fatal("the user's config was modified by a refused run")
	}
	// -force rewrites the config but keeps the token and certificate.
	if _, err := Run(Options{Dir: dir, Force: true}); err != nil {
		t.Fatal(err)
	}
	tok2, _ := os.ReadFile(r.TokenFile)
	crt2, _ := os.ReadFile(r.CertFile)
	if string(tok1) != string(tok2) || string(crt1) != string(crt2) {
		t.Fatal("-force must not rotate the existing token or certificate")
	}
}

func TestInitCanDisableProxyAndCCP(t *testing.T) {
	r, err := Run(Options{Dir: filepath.Join(t.TempDir(), "gw"), ProxyPort: 0, CCPPort: 0})
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(r.Config)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Proxy.Listen != "" || cfg.CCP.Listen != "" {
		t.Fatalf("proxy/ccp should be off: %+v %+v", cfg.Proxy, cfg.CCP)
	}
}
