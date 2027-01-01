package spiffe

import (
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"strconv"
	"testing"
	"time"

	"github.com/spiffe/go-spiffe/v2/bundle/x509bundle"
	"github.com/spiffe/go-spiffe/v2/spiffeid"
	"github.com/spiffe/go-spiffe/v2/spiffetls/tlsconfig"

	"github.com/Weaverlab-xyz/Credential-Gateway/internal/config"
	"github.com/Weaverlab-xyz/Credential-Gateway/internal/metrics"
	"github.com/Weaverlab-xyz/Credential-Gateway/internal/spiffe/spiffetest"
)

const bundleUpdates = "ccgateway_spiffe_bundle_updates_total"

func init() { workloadRetry = 50 * time.Millisecond } // set once, like the knobs in spiffe_test.go

func workloadAuthority(t *testing.T, w *spiffetest.WorkloadAPI) *Authority {
	t.Helper()
	fast(t)
	return Configure(&config.SpiffeConfig{WorkloadAPI: w.Addr()}, t.Logf)
}

// serveTLS runs an HTTPS listener the way the gateway's tls_spiffe listeners are set up: the certificate comes
// from the Workload API at each handshake and client certificates are checked against the live bundles.
func serveTLS(t *testing.T, a *Authority) string {
	t.Helper()
	tc := &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: ServerCertificate, ClientAuth: tls.VerifyClientCertIfGiven}
	tc.GetConfigForClient = func(*tls.ClientHelloInfo) (*tls.Config, error) {
		c := tc.Clone()
		c.GetConfigForClient = nil
		c.ClientCAs = a.ClientCAs(nil)
		return c, nil
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{TLSConfig: tc, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		who := "anonymous"
		if r.TLS != nil && len(r.TLS.PeerCertificates) > 0 {
			if id, _, err := a.VerifyX509(r.TLS.PeerCertificates); err == nil {
				who = id.String()
			}
		}
		_, _ = io.WriteString(w, who)
	})}
	go func() { _ = srv.ServeTLS(ln, "", "") }()
	t.Cleanup(func() { _ = srv.Close() })
	return ln.Addr().String()
}

func clientFor(d *spiffetest.Domain, want spiffeid.ID, cert *tls.Certificate) *http.Client {
	td := spiffeid.RequireTrustDomainFromString(d.Name)
	tc := tlsconfig.TLSClientConfig(x509bundle.FromX509Authorities(td, []*x509.Certificate{d.CA}), tlsconfig.AuthorizeID(want))
	if cert != nil {
		tc.Certificates = []tls.Certificate{*cert}
	}
	return &http.Client{Transport: &http.Transport{TLSClientConfig: tc, DisableKeepAlives: true}, Timeout: 5 * time.Second}
}

func get(c *http.Client, addr string) (string, *x509.Certificate, error) {
	resp, err := c.Get("https://" + addr + "/")
	if err != nil {
		return "", nil, err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return string(b), resp.TLS.PeerCertificates[0], nil
}

func TestTheListenerRefusesUntilTheFirstSVIDThenFollowsRotation(t *testing.T) {
	d := spiffetest.NewDomain(t, "example.org")
	w := spiffetest.NewWorkloadAPI(t)
	a := workloadAuthority(t, w)
	addr := serveTLS(t, a)
	self := spiffeid.RequireFromString("spiffe://example.org/gateway")
	c := clientFor(d, self, nil)

	if Ready(true) || Ready(false) {
		t.Fatal("ready before any SVID arrived")
	}
	if _, err := ServerCertificate(nil); err == nil {
		t.Fatal("a certificate was offered before any SVID arrived")
	}
	if _, _, err := get(c, addr); err == nil {
		t.Fatal("a connection was served before the first SVID")
	}

	first := w.Push(t, d, "/gateway")
	waitFor(t, "readiness", func() bool { return Ready(true) })
	if id, ok := a.SelfID(); !ok || id != self {
		t.Fatalf("the gateway's own ID: %v %v", id, ok)
	}
	if body, cert, err := get(c, addr); err != nil || body != "anonymous" || cert.SerialNumber.Cmp(first.SerialNumber) != 0 {
		t.Fatalf("first SVID: %q %v", body, err)
	}
	if v := metrics.Default.Value(bundleUpdates, "source", "workload_api"); v < 1 {
		t.Fatalf("bundle update counter %d", v)
	}

	// Rotation: a new SVID, same bundle. The next connection presents it and the listener never restarted.
	second := w.Push(t, d, "/gateway")
	waitFor(t, "the rotated SVID", func() bool {
		_, cert, err := get(c, addr)
		return err == nil && cert.SerialNumber.Cmp(second.SerialNumber) == 0
	})
	// A client that expects another SPIFFE ID refuses the gateway.
	if _, _, err := get(clientFor(d, spiffeid.RequireFromString("spiffe://example.org/impostor"), nil), addr); err == nil {
		t.Fatal("a client expecting a different SPIFFE ID accepted the gateway")
	}
}

func TestRotationOfTheCAIsFollowed(t *testing.T) {
	d := spiffetest.NewDomain(t, "example.org")
	w := spiffetest.NewWorkloadAPI(t)
	a := workloadAuthority(t, w)
	w.Push(t, d, "/gateway")
	waitFor(t, "readiness", func() bool { return Ready(true) })
	before := metrics.Default.Value(bundleUpdates, "source", "workload_api")

	// An SVID alone does not count as a bundle update.
	w.Push(t, d, "/gateway")
	time.Sleep(200 * time.Millisecond)
	if v := metrics.Default.Value(bundleUpdates, "source", "workload_api"); v != before {
		t.Fatalf("an SVID rotation counted as a bundle update (%d -> %d)", before, v)
	}

	oldCert, _ := d.SVID(t, "/agent/old")
	if _, _, err := a.VerifyX509([]*x509.Certificate{oldCert}); err != nil {
		t.Fatal(err)
	}
	d.Rotate(t)
	w.Push(t, d, "/gateway")
	waitFor(t, "the new bundle", func() bool { return metrics.Default.Value(bundleUpdates, "source", "workload_api") > before })
	newCert, _ := d.SVID(t, "/agent/new")
	waitFor(t, "the new CA to be trusted", func() bool { _, _, err := a.VerifyX509([]*x509.Certificate{newCert}); return err == nil })
	if _, _, err := a.VerifyX509([]*x509.Certificate{oldCert}); err == nil {
		t.Fatal("a certificate from the replaced CA is still trusted")
	}
}

func TestClientsAreVerifiedAgainstTheWorkloadBundles(t *testing.T) {
	own := spiffetest.NewDomain(t, "example.org")
	fed := spiffetest.NewDomain(t, "partner.example")
	stranger := spiffetest.NewDomain(t, "stranger.example")
	w := spiffetest.NewWorkloadAPI(t)
	a := workloadAuthority(t, w)
	w.Push(t, own, "/gateway", fed)
	waitFor(t, "readiness", func() bool { return Ready(true) })
	addr := serveTLS(t, a)
	gw := spiffeid.RequireFromString("spiffe://example.org/gateway")

	for name, tc := range map[string]struct {
		d    *spiffetest.Domain
		path string
		ok   bool
	}{
		"own trust domain":       {own, "/agent/a", true},
		"a federated one":        {fed, "/agent/b", true},
		"a domain nobody listed": {stranger, "/agent/c", false},
	} {
		cert, key := tc.d.SVID(t, tc.path)
		c := clientFor(own, gw, &tls.Certificate{Certificate: [][]byte{cert.Raw}, PrivateKey: key})
		body, _, err := get(c, addr)
		if tc.ok && (err != nil || body != "spiffe://"+tc.d.Name+tc.path) {
			t.Errorf("%s: %q %v", name, body, err)
		}
		// A Go client does not offer a certificate the server's CA list excludes, so "refused" is either a failed
		// handshake or a request that arrives with no identity.
		if !tc.ok && err == nil && body != "anonymous" {
			t.Errorf("%s: accepted (%q)", name, body)
		}
	}
	// Both domains are known without a trust_domains entry.
	for _, n := range []string{"example.org", "partner.example"} {
		if !a.Knows(spiffeid.RequireFromString("spiffe://" + n + "/x")) {
			t.Errorf("%s is not known", n)
		}
	}
	if a.Knows(spiffeid.RequireFromString("spiffe://stranger.example/x")) {
		t.Error("a domain the agent never vouched for is known")
	}
}

func TestJWTSVIDsAreVerifiedAgainstTheWorkloadBundles(t *testing.T) {
	own := spiffetest.NewDomain(t, "example.org")
	fed := spiffetest.NewDomain(t, "partner.example")
	w := spiffetest.NewWorkloadAPI(t)
	a := workloadAuthority(t, w)
	w.Push(t, own, "/gateway", fed)
	waitFor(t, "JWT bundles", func() bool {
		_, _, err := a.VerifyJWT(fed.JWT(t, "/agent/j", []string{"ccgateway"}, time.Hour))
		return err == nil
	})
	if id, _, err := a.VerifyJWT(own.JWT(t, "/agent/j", []string{"ccgateway"}, time.Hour)); err != nil || id.String() != "spiffe://example.org/agent/j" {
		t.Fatalf("own domain: %v %v", id, err)
	}
	if _, _, err := a.VerifyJWT(own.JWT(t, "/agent/j", []string{"other"}, time.Hour)); err == nil {
		t.Error("a JWT-SVID for another audience was accepted")
	}
	if _, _, err := a.VerifyJWT(spiffetest.NewDomain(t, "stranger.example").JWT(t, "/x", []string{"ccgateway"}, time.Hour)); err == nil {
		t.Error("a JWT-SVID from a trust domain the agent does not vouch for was accepted")
	}
}

func TestSVIDExpiryGaugeAndAnUnchangedConfigurationKeepsTheSource(t *testing.T) {
	d := spiffetest.NewDomain(t, "example.org")
	w := spiffetest.NewWorkloadAPI(t)
	a := workloadAuthority(t, w)
	cert := w.Push(t, d, "/gateway")
	waitFor(t, "readiness", func() bool { return Ready(true) })

	var out stringsBuilder
	metrics.Default.Expose(&out)
	if want := "ccgateway_spiffe_svid_expiry_timestamp_seconds " + formatUnix(cert.NotAfter); !contains(out.String(), want) {
		t.Fatalf("expiry gauge missing %q in:\n%s", want, out.String())
	}
	// A reload with the same spiffe section keeps the running source and its SVID.
	if b := Configure(&config.SpiffeConfig{WorkloadAPI: w.Addr()}, t.Logf); b != a || !Ready(true) {
		t.Fatal("an unchanged configuration restarted the Workload API source")
	}
	// Removing the section stops it; the gateway is then "ready" as far as SPIFFE is concerned.
	Configure(nil, nil)
	if !Ready(true) || Current() != nil {
		t.Fatal("still waiting on a Workload API after the section was removed")
	}
}

// An agent that stops answering leaves the gateway with an SVID that runs out: a listener that presents it then
// refuses every connection, so the gateway must stop reporting ready, and recover by itself when a new one arrives.
func TestAnExpiredSVIDMakesATLSSpiffeGatewayNotReady(t *testing.T) {
	d := spiffetest.NewDomain(t, "example.org")
	w := spiffetest.NewWorkloadAPI(t)
	workloadAuthority(t, w)
	w.SVIDOpts = []spiffetest.Opt{func(c *x509.Certificate) { c.NotAfter = time.Now().Add(3 * time.Second) }}
	w.Push(t, d, "/gateway")
	waitFor(t, "readiness", func() bool { return Ready(true) })
	waitFor(t, "not ready after the SVID expired", func() bool { return !Ready(true) })
	if _, err := ServerCertificate(nil); err == nil {
		t.Fatal("an expired SVID was offered")
	}
	if !Ready(false) {
		t.Fatal("a gateway that only takes bundles from the Workload API can still serve")
	}
	w.SVIDOpts = nil
	w.Push(t, d, "/gateway")
	waitFor(t, "readiness after the renewal", func() bool { return Ready(true) })
}

type stringsBuilder struct{ b []byte }

func (s *stringsBuilder) Write(p []byte) (int, error) { s.b = append(s.b, p...); return len(p), nil }
func (s *stringsBuilder) String() string              { return string(s.b) }

func contains(s, sub string) bool { return len(sub) <= len(s) && indexOf(s, sub) >= 0 }
func indexOf(s, sub string) int {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return i
		}
	}
	return -1
}
func formatUnix(t time.Time) string { return strconv.FormatInt(t.Unix(), 10) }
