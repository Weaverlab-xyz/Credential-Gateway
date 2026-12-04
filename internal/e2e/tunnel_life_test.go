package e2e

import (
	"bufio"
	"crypto/tls"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/Weaverlab-xyz/Credential-Gateway/internal/config"
	"github.com/Weaverlab-xyz/Credential-Gateway/internal/proxy"
)

// openTunnel opens a CONNECT tunnel and returns a function that sends one request through it.
func (r *tunnelRig) openTunnel(t *testing.T) func() error {
	t.Helper()
	line, c := r.rawConnect(t, r.host)
	if !strings.Contains(line, "200") {
		t.Fatalf("tunnel not established: %q", line)
	}
	t.Cleanup(func() { c.Close() })
	c.SetDeadline(time.Time{})
	tc := tls.Client(c, &tls.Config{ServerName: strings.Split(r.host, ":")[0], RootCAs: r.caPool})
	if err := tc.Handshake(); err != nil {
		t.Fatal(err)
	}
	br := bufio.NewReader(tc)
	return func() error {
		tc.SetDeadline(time.Now().Add(3 * time.Second))
		if _, err := fmt.Fprintf(tc, "GET /key/x HTTP/1.1\r\nHost: %s\r\n\r\n", r.host); err != nil {
			return err
		}
		resp, err := http.ReadResponse(br, nil)
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		io.Copy(io.Discard, resp.Body)
		if resp.StatusCode != 200 {
			return fmt.Errorf("status %d", resp.StatusCode)
		}
		return nil
	}
}

const keyConnectorYAML = "name: key\nmatch: {host: HOST, path_prefix: /key}\nprovider: wlc\nref: {path: prod/token}\ninject: {type: header, header: X-Api-Key}\ncallers: [app]\n"

// The caller is identified when the tunnel opens, so a tunnel must end: after a fixed maximum life.
func TestTunnelEndsAfterItsMaximumLife(t *testing.T) {
	r := buildRig(t, rigOpts{withCA: true, caller: config.Caller{Name: "app", CIDRs: []string{"127.0.0.0/8"}}, tunnelLife: 600 * time.Millisecond,
		files: func(host string) map[string]string {
			return map[string]string{"key.yaml": strings.ReplaceAll(keyConnectorYAML, "HOST", host)}
		}})
	send := r.openTunnel(t)
	if err := send(); err != nil {
		t.Fatalf("a request inside a fresh tunnel: %v", err)
	}
	time.Sleep(900 * time.Millisecond)
	if err := send(); err == nil {
		t.Fatal("a request went through after the tunnel's maximum life")
	}
}

// Disabling or revoking a caller ends its open tunnels at once.
func TestRevokingACallerClosesItsOpenTunnels(t *testing.T) {
	r := newTunnelRig(t, true, "127.0.0.0/8")
	send := r.openTunnel(t)
	if err := send(); err != nil {
		t.Fatal(err)
	}
	if n := proxy.CloseTunnels("nobody"); n != 0 {
		t.Fatalf("closed %d tunnels for a caller with none", n)
	}
	if n := proxy.CloseTunnels("app"); n != 1 {
		t.Fatalf("closed %d tunnels, want 1", n)
	}
	if err := send(); err == nil {
		t.Fatal("a request went through a tunnel whose caller was revoked")
	}
}

// A caller's own expiry ends its tunnels even when the maximum life is far away.
func TestTunnelEndsWhenItsCallerExpires(t *testing.T) {
	exp := time.Now().Add(800 * time.Millisecond).UTC().Format(time.RFC3339Nano)
	r := buildRig(t, rigOpts{withCA: true, caller: config.Caller{Name: "app", CIDRs: []string{"127.0.0.0/8"}, Expires: exp}, tunnelLife: time.Hour,
		files: func(host string) map[string]string {
			return map[string]string{"key.yaml": strings.ReplaceAll(keyConnectorYAML, "HOST", host)}
		}})
	send := r.openTunnel(t)
	if err := send(); err != nil {
		t.Fatalf("a request inside a fresh tunnel: %v", err)
	}
	time.Sleep(1200 * time.Millisecond)
	if err := send(); err == nil {
		t.Fatal("a request went through after its caller expired")
	}
}
