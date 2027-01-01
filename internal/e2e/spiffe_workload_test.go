package e2e

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/spiffe/go-spiffe/v2/bundle/x509bundle"
	"github.com/spiffe/go-spiffe/v2/spiffeid"
	"github.com/spiffe/go-spiffe/v2/spiffetls/tlsconfig"

	"github.com/Weaverlab-xyz/Credential-Gateway/internal/spiffe/spiffetest"
)

// The real binary with a tls_spiffe listener against a fake Workload API: not ready and refusing connections
// until the first SVID arrives, then serving it, and following a rotation without a restart.
func TestTLSSpiffeListenerServesTheGatewaysSVIDAndFollowsRotation(t *testing.T) {
	d := spiffetest.NewDomain(t, "example.org")
	agent := spiffetest.NewWorkloadAPI(t)
	ccp, ops := freePort(t), freePort(t)
	cfg := fmt.Sprintf("audit_file: ./audit.jsonl\nconnectors_dir: ./connectors\nspiffe:\n  workload_api: %s\nccp:\n  listen: 127.0.0.1:%d\n  tls_spiffe: true\nops:\n  listen: 127.0.0.1:%d\n", agent.Addr(), ccp, ops)
	p := launch(t, cfg)
	opsURL := fmt.Sprintf("http://127.0.0.1:%d", ops)
	ccpAddr := fmt.Sprintf("127.0.0.1:%d", ccp)
	eventually(t, "the ops listener", 20*time.Second, func() bool { c, _ := get(t, opsURL+"/healthz"); return c == 200 }, p)

	gw := spiffeid.RequireFromString("spiffe://example.org/gateway")
	client := tlsconfig.TLSClientConfig(x509bundle.FromX509Authorities(spiffeid.RequireTrustDomainFromString(d.Name), []*x509.Certificate{d.CA}), tlsconfig.AuthorizeID(gw))
	dial := func() (*x509.Certificate, error) {
		c, err := tls.DialWithDialer(&net.Dialer{Timeout: 3 * time.Second}, "tcp", ccpAddr, client)
		if err != nil {
			return nil, err
		}
		defer c.Close()
		return c.ConnectionState().PeerCertificates[0], nil
	}

	if c, _ := get(t, opsURL+"/readyz"); c != 503 {
		t.Fatalf("/readyz must report not ready before the first SVID, got %d", c)
	}
	if _, err := dial(); err == nil {
		t.Fatal("a TLS connection was served before the gateway had an SVID")
	}

	first := agent.Push(t, d, "/gateway")
	eventually(t, "readiness after the first SVID", 20*time.Second, func() bool { c, _ := get(t, opsURL+"/readyz"); return c == 200 }, p)
	cert, err := dial()
	if err != nil || cert.SerialNumber.Cmp(first.SerialNumber) != 0 {
		t.Fatalf("the gateway must present its SVID, verified by its SPIFFE ID: %v\n%s", err, p.logs())
	}

	second := agent.Push(t, d, "/gateway")
	eventually(t, "the rotated SVID", 20*time.Second, func() bool {
		c, err := dial()
		return err == nil && c.SerialNumber.Cmp(second.SerialNumber) == 0
	}, p)
	select {
	case <-p.done:
		t.Fatalf("the gateway exited during a rotation\n%s", p.logs())
	default:
	}

	_, metrics := get(t, opsURL+"/metrics")
	for _, want := range []string{
		fmt.Sprintf("ccgateway_spiffe_svid_expiry_timestamp_seconds %d", second.NotAfter.Unix()),
		`ccgateway_spiffe_bundle_updates_total{source="workload_api"} 1`,
		"ccgateway_ready 1",
	} {
		if !strings.Contains(metrics, want) {
			t.Fatalf("metrics are missing %q:\n%s", want, metrics)
		}
	}
}
