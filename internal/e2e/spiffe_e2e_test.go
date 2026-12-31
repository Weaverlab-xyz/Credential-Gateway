package e2e

import (
	"crypto/tls"
	"crypto/x509"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/Weaverlab-xyz/Credential-Gateway/internal/config"
	"github.com/Weaverlab-xyz/Credential-Gateway/internal/spiffe"
	"github.com/Weaverlab-xyz/Credential-Gateway/internal/spiffe/spiffetest"
)

func spiffeRig(t *testing.T, d *spiffetest.Domain) *reverseRig {
	t.Helper()
	t.Cleanup(spiffe.Reset)
	return setupReverse(t, func(c *config.Config) {
		c.Spiffe = &config.SpiffeConfig{JWTAudience: "gw", TrustDomains: []config.SpiffeTrustDomain{{Name: d.Name, BundleFile: d.WriteBundle(t, t.TempDir())}}}
		c.Callers = []config.Caller{{Name: "agent", Spiffe: &config.SpiffeMatch{IDPrefix: []string{"spiffe://" + d.Name + "/agent/"}}}}
	})
}

func TestASpiffeJWTCallerReachesTheUpstreamWithTheSafesToken(t *testing.T) {
	d := spiffetest.NewDomain(t, "example.org")
	rr := spiffeRig(t, d)
	status, _, body := rr.get(t, "/pathfinder/ping", d.JWT(t, "/agent/planner", []string{"gw"}, time.Hour), nil)
	if status != 200 || body != "pong " {
		t.Fatalf("%d %q", status, body)
	}
	if got := <-rr.seen; got.Header.Get("Authorization") != "Bearer wlc-key" {
		t.Fatalf("the Safe's token must be injected, and the SVID never forwarded: %q", got.Header.Get("Authorization"))
	}
	for name, tok := range map[string]string{
		"wrong audience": d.JWT(t, "/agent/planner", []string{"x"}, time.Hour),
		"outside prefix": d.JWT(t, "/admin/root", []string{"gw"}, time.Hour),
		"expired":        d.JWT(t, "/agent/planner", []string{"gw"}, -time.Hour),
	} {
		if status, _, _ := rr.get(t, "/pathfinder/ping", tok, nil); status == 200 {
			t.Errorf("%s was served", name)
		}
	}
}

func TestASpiffeX509CallerOverMutualTLS(t *testing.T) {
	d := spiffetest.NewDomain(t, "example.org")
	rr := spiffeRig(t, d)
	// The matcher (and with it the SPIFFE authority) is built on first use in this rig; the daemon builds it at startup.
	rr.get(t, "/pathfinder/ping", d.JWT(t, "/agent/warmup", []string{"gw"}, time.Hour), nil)
	// The listener as cmd/ccgateway builds it: the bundle's roots at the handshake, the identity layer decides.
	tlsGW := httptest.NewUnstartedServer(rr.gw.Config.Handler)
	tlsGW.TLS = &tls.Config{ClientAuth: tls.VerifyClientCertIfGiven, GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) {
		return &tls.Config{ClientAuth: tls.VerifyClientCertIfGiven, ClientCAs: spiffe.Current().ClientCAs(nil), Certificates: tlsGW.TLS.Certificates}, nil
	}}
	tlsGW.StartTLS()
	t.Cleanup(tlsGW.Close)
	rr.gw = tlsGW
	srvPool := x509.NewCertPool()
	srvPool.AddCert(rr.gw.Certificate())

	call := func(dom *spiffetest.Domain, path string) (int, error) {
		c, key := dom.SVID(t, path)
		cl := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: srvPool, Certificates: []tls.Certificate{{Certificate: [][]byte{c.Raw}, PrivateKey: key}}}, DisableKeepAlives: true}}
		resp, err := cl.Get(rr.gw.URL + "/pathfinder/ping")
		if err != nil {
			return 0, err
		}
		defer resp.Body.Close()
		_, _ = io.Copy(io.Discard, resp.Body)
		return resp.StatusCode, nil
	}
	if status, err := call(d, "/agent/planner"); err != nil || status != 200 {
		t.Fatalf("a real SVID: %d %v", status, err)
	}
	if status, err := call(d, "/admin/root"); err == nil && status == 200 {
		t.Fatal("an SVID outside the caller's prefix was served")
	}
	if status, err := call(spiffetest.NewDomain(t, "example.org"), "/agent/planner"); err == nil && status == 200 {
		t.Fatal("a certificate from an unknown authority was served")
	}
}
