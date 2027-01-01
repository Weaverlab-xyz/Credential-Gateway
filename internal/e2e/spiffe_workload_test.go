package e2e

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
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

// The real binary with a spiffe section and ordinary certificate files: the listener must serve those files to
// everybody, and accept a caller's SVID. (The per-connection TLS settings SPIFFE needs once left the files out, so
// every handshake failed; a test that builds its own listener cannot see that.)
func TestCertificateFilesWorkTogetherWithSpiffeCallers(t *testing.T) {
	d := spiffetest.NewDomain(t, "example.org")
	dir := t.TempDir()
	server := spiffetest.NewDomain(t, "server.test")
	cert, key := server.SVID(t, "/listener")
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	certFile, keyFile := filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key")
	if err := errors.Join(os.WriteFile(certFile, spiffetest.PEM(cert), 0o600),
		os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0o600)); err != nil {
		t.Fatal(err)
	}
	ccp, reverse, ops := freePort(t), freePort(t), freePort(t)
	files := fmt.Sprintf("  tls_cert: %q\n  tls_key: %q\n", certFile, keyFile)
	p := launch(t, fmt.Sprintf("audit_file: ./audit.jsonl\nconnectors_dir: ./connectors\nspiffe:\n  trust_domains:\n    - {name: example.org, bundle_file: %q}\n"+
		"ccp:\n  listen: 127.0.0.1:%d\n%sreverse:\n  listen: 127.0.0.1:%d\n%sops:\n  listen: 127.0.0.1:%d\n", d.WriteBundle(t, dir), ccp, files, reverse, files, ops))
	eventually(t, "readiness", 20*time.Second, func() bool {
		c, _ := get(t, fmt.Sprintf("http://127.0.0.1:%d/readyz", ops))
		return c == 200
	}, p)

	svid, svidKey := d.SVID(t, "/agent/planner")
	stranger, strangerKey := spiffetest.NewDomain(t, "example.org").SVID(t, "/agent/planner")
	for _, port := range []int{ccp, reverse} {
		dial := func(certs ...tls.Certificate) error {
			c, err := tls.DialWithDialer(&net.Dialer{Timeout: 3 * time.Second}, "tcp", fmt.Sprintf("127.0.0.1:%d", port), &tls.Config{
				InsecureSkipVerify: true, NextProtos: []string{"h2", "http/1.1"},
				GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
					if len(certs) == 0 {
						return &tls.Certificate{}, nil
					}
					return &certs[0], nil
				}})
			if err != nil {
				return err
			}
			defer c.Close()
			if got := c.ConnectionState(); !got.PeerCertificates[0].Equal(cert) {
				return errors.New("the listener did not present its certificate file")
			} else if got.NegotiatedProtocol != "h2" {
				return fmt.Errorf("negotiated %q: HTTP/2 should be offered as on any other listener", got.NegotiatedProtocol)
			}
			// TLS 1.3 reports a refused client certificate on the first read.
			_ = c.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
			var ne net.Error
			if _, err := c.Read(make([]byte, 1)); err != nil && (!errors.As(err, &ne) || !ne.Timeout()) {
				return err
			}
			return nil
		}
		if err := dial(); err != nil {
			t.Fatalf("a client with no certificate: %v\n%s", err, p.logs())
		}
		if err := dial(tls.Certificate{Certificate: [][]byte{svid.Raw}, PrivateKey: svidKey}); err != nil {
			t.Fatalf("a client with an SVID: %v\n%s", err, p.logs())
		}
		if err := dial(tls.Certificate{Certificate: [][]byte{stranger.Raw}, PrivateKey: strangerKey}); err == nil {
			t.Fatal("a certificate from an unknown authority passed the handshake")
		}
	}
}
