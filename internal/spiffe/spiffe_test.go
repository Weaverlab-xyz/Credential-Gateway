package spiffe

import (
	"bytes"
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Weaverlab-xyz/Credential-Gateway/internal/config"
	"github.com/Weaverlab-xyz/Credential-Gateway/internal/spiffe/spiffetest"
)

// The timing knobs are set once for the whole test binary and never restored: background goroutines of a
// finished test may still read them, so changing them per test is a data race.
func init() {
	defaultRefresh, minRefresh, retryAfter, filePoll = 50*time.Millisecond, 10*time.Millisecond, 50*time.Millisecond, 20*time.Millisecond
}

func fast(t *testing.T) {
	t.Helper()
	t.Cleanup(Reset)
}

func fileAuthority(t *testing.T, doms ...*spiffetest.Domain) *Authority {
	t.Helper()
	fast(t)
	dir := t.TempDir()
	cfg := &config.SpiffeConfig{JWTAudience: "gw"}
	for _, d := range doms {
		cfg.TrustDomains = append(cfg.TrustDomains, config.SpiffeTrustDomain{Name: d.Name, BundleFile: d.WriteBundle(t, dir)})
	}
	return Configure(cfg, t.Logf)
}

func waitFor(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for i := 0; i < 200; i++ {
		if ok() {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatal("timed out waiting for " + what)
}

func TestJWTSVIDsAreVerifiedAgainstTheBundle(t *testing.T) {
	d := spiffetest.NewDomain(t, "example.org")
	other := spiffetest.NewDomain(t, "other.example")
	a := fileAuthority(t, d)
	if id, exp, err := a.VerifyJWT(d.JWT(t, "/agent/planner", []string{"gw"}, time.Hour)); err != nil || id.String() != "spiffe://example.org/agent/planner" || time.Until(exp) < 30*time.Minute {
		t.Fatalf("a good JWT-SVID: %v %v %v", id, exp, err)
	}
	for name, tok := range map[string]string{
		"wrong audience":         d.JWT(t, "/agent/planner", []string{"someone-else"}, time.Hour),
		"expired":                d.JWT(t, "/agent/planner", []string{"gw"}, -time.Hour),
		"a trust domain we lack": other.JWT(t, "/agent/planner", []string{"gw"}, time.Hour),
		"not a token":            "abc.def.ghi",
	} {
		if _, _, err := a.VerifyJWT(tok); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	// A token signed by the right domain's name but with a key that is not in its bundle.
	forged := spiffetest.NewDomain(t, "example.org")
	if _, _, err := a.VerifyJWT(forged.JWT(t, "/agent/planner", []string{"gw"}, time.Hour)); err == nil {
		t.Error("a token signed with a key the bundle does not hold was accepted")
	}
}

func TestBundleFileRotationIsPickedUp(t *testing.T) {
	fast(t)
	d := spiffetest.NewDomain(t, "example.org")
	dir := t.TempDir()
	path := d.WriteBundle(t, dir)
	cfg := &config.SpiffeConfig{JWTAudience: "gw", TrustDomains: []config.SpiffeTrustDomain{{Name: d.Name, BundleFile: path}}}
	a := Configure(cfg, t.Logf)
	old := d.JWT(t, "/a", []string{"gw"}, time.Hour)
	if _, _, err := a.VerifyJWT(old); err != nil {
		t.Fatal(err)
	}
	d.Rotate(t)
	fresh := d.JWT(t, "/a", []string{"gw"}, time.Hour)
	if _, _, err := a.VerifyJWT(fresh); err == nil {
		t.Fatal("a key the bundle does not hold yet was accepted")
	}
	if err := os.WriteFile(path, d.BundleJSON(t), 0o600); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "the rotated bundle", func() bool { _, _, err := a.VerifyJWT(fresh); return err == nil })
	if _, _, err := a.VerifyJWT(old); err == nil {
		t.Fatal("the retired key still verifies")
	}
}

// A replacement that keeps the file's size and modification time (cp -p, or a coarse filesystem clock) must still
// be noticed: missing it would leave the retired keys trusted.
func TestBundleFileRotationWithTheSameSizeAndTime(t *testing.T) {
	fast(t)
	d := spiffetest.NewDomain(t, "example.org")
	path := filepath.Join(t.TempDir(), "bundle.json")
	when := time.Now().Add(-time.Hour).Truncate(time.Second)
	write := func() {
		t.Helper()
		raw := d.BundleJSON(t)
		raw = append(raw, bytes.Repeat([]byte(" "), 16384-len(raw))...)
		tmp := path + ".new"
		if err := os.WriteFile(tmp, raw, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(tmp, when, when); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(tmp, path); err != nil {
			t.Fatal(err)
		}
	}
	write()
	a := Configure(&config.SpiffeConfig{JWTAudience: "gw", TrustDomains: []config.SpiffeTrustDomain{{Name: d.Name, BundleFile: path}}}, t.Logf)
	old := d.JWT(t, "/a", []string{"gw"}, time.Hour)
	if _, _, err := a.VerifyJWT(old); err != nil {
		t.Fatal(err)
	}
	time.Sleep(5 * filePoll) // the watcher is running and has seen the first file
	d.Rotate(t)
	fresh := d.JWT(t, "/a", []string{"gw"}, time.Hour)
	write()
	waitFor(t, "the rotated bundle", func() bool { _, _, err := a.VerifyJWT(fresh); return err == nil })
	if _, _, err := a.VerifyJWT(old); err == nil {
		t.Fatal("the retired key still verifies")
	}
}

func TestX509SVIDsAreVerifiedPerTrustDomain(t *testing.T) {
	d := spiffetest.NewDomain(t, "example.org")
	other := spiffetest.NewDomain(t, "other.example")
	a := fileAuthority(t, d, other)
	good, _ := d.SVID(t, "/agent/planner")
	if id, _, err := a.VerifyX509([]*x509.Certificate{good}); err != nil || id.String() != "spiffe://example.org/agent/planner" {
		t.Fatalf("%v %v", id, err)
	}
	expired, _ := d.SVID(t, "/agent/planner", spiffetest.Expired)
	isCA, _ := d.SVID(t, "/agent/planner", spiffetest.IsCA)
	// Issued by example.org's CA but naming an identity in the other trust domain.
	crossed, _ := d.SVID(t, "/x", spiffetest.WithURI("spiffe://other.example/agent/admin"))
	stranger := spiffetest.NewDomain(t, "example.org")
	foreign, _ := stranger.SVID(t, "/agent/planner")
	for name, c := range map[string]*x509.Certificate{"expired": expired, "a CA certificate": isCA, "claims another trust domain": crossed, "an unknown CA": foreign} {
		if _, _, err := a.VerifyX509([]*x509.Certificate{c}); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	// The name-based certificate rules must not honor a crossed certificate either.
	if a.TrustedIfSpiffe([]*x509.Certificate{crossed}) {
		t.Error("a certificate claiming another trust domain's identity must not pass the legacy name rules")
	}
	if !a.TrustedIfSpiffe([]*x509.Certificate{good}) {
		t.Error("a good SVID should pass")
	}
	nonSpiffe, _ := d.SVID(t, "/x", spiffetest.WithURI("https://example.com/not-spiffe"))
	if !a.TrustedIfSpiffe([]*x509.Certificate{nonSpiffe}) {
		t.Error("a certificate with no SPIFFE ID is left to the listener's own CA setup")
	}
}

func TestBundleEndpointRefreshAndStaleness(t *testing.T) {
	fast(t)
	d := spiffetest.NewDomain(t, "example.org")
	var current atomic.Value
	current.Store(d.BundleJSON(t))
	var down atomic.Bool
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if down.Load() {
			http.Error(w, "down", http.StatusServiceUnavailable)
			return
		}
		_, _ = w.Write(current.Load().([]byte))
	}))
	defer srv.Close()
	ca := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(ca, spiffetest.PEM(srv.Certificate()), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := &config.SpiffeConfig{JWTAudience: "gw", TrustDomains: []config.SpiffeTrustDomain{{Name: d.Name, BundleEndpoint: srv.URL, CAFile: ca}}}
	a := Configure(cfg, t.Logf)
	tok := d.JWT(t, "/a", []string{"gw"}, time.Hour)
	waitFor(t, "the first bundle", func() bool { _, _, err := a.VerifyJWT(tok); return err == nil })

	d.Rotate(t)
	current.Store(d.BundleJSON(t))
	fresh := d.JWT(t, "/a", []string{"gw"}, time.Hour)
	waitFor(t, "the rotated bundle", func() bool { _, _, err := a.VerifyJWT(fresh); return err == nil })

	// An endpoint that goes away: the last good bundle keeps working until it is stale, then the domain is untrusted.
	down.Store(true)
	time.Sleep(150 * time.Millisecond)
	if _, _, err := a.VerifyJWT(fresh); err != nil {
		t.Fatalf("the last good bundle should be kept while the endpoint is down: %v", err)
	}
	a.mu.Lock()
	a.tds[d.Name].staleAfter = 50 * time.Millisecond
	a.mu.Unlock()
	if _, _, err := a.VerifyJWT(fresh); err == nil {
		t.Fatal("a bundle that has not been refreshed for longer than max_stale must stop being trusted")
	}
}

func TestAnUnreachableEndpointFailsClosedAtStart(t *testing.T) {
	fast(t)
	cfg := &config.SpiffeConfig{JWTAudience: "gw", TrustDomains: []config.SpiffeTrustDomain{{Name: "example.org", BundleEndpoint: "https://127.0.0.1:1"}}}
	a := Configure(cfg, t.Logf)
	d := spiffetest.NewDomain(t, "example.org")
	if _, _, err := a.VerifyJWT(d.JWT(t, "/a", []string{"gw"}, time.Hour)); err == nil {
		t.Fatal("with no bundle nothing can be trusted")
	}
}

func TestConfigureReusesAnUnchangedAuthority(t *testing.T) {
	d := spiffetest.NewDomain(t, "example.org")
	a := fileAuthority(t, d)
	if b := Configure(&config.SpiffeConfig{JWTAudience: "gw", TrustDomains: a.cfgForTest()}, nil); b != a {
		t.Fatal("an unchanged configuration should keep the running authority")
	}
	if Configure(nil, nil) != nil || Current() != nil {
		t.Fatal("removing the section stops the authority")
	}
}
