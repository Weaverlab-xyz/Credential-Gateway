package e2e

import (
	"bufio"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Weaverlab-xyz/Credential-Gateway/internal/app"
	"github.com/Weaverlab-xyz/Credential-Gateway/internal/approval"
	"github.com/Weaverlab-xyz/Credential-Gateway/internal/audit"
	"github.com/Weaverlab-xyz/Credential-Gateway/internal/broker"
	"github.com/Weaverlab-xyz/Credential-Gateway/internal/config"
	"github.com/Weaverlab-xyz/Credential-Gateway/internal/connector"
	"github.com/Weaverlab-xyz/Credential-Gateway/internal/mitm"
	"github.com/Weaverlab-xyz/Credential-Gateway/internal/provider"
	"github.com/Weaverlab-xyz/Credential-Gateway/internal/proxy"
)

type tunnelRig struct {
	gw        *httptest.Server
	upstream  *httptest.Server
	host      string // upstream host:port, the connector key
	ca        *mitm.CA
	caPool    *x509.CertPool
	seen      chan http.Header
	approvals *approval.Store
}

func newTunnelRig(t *testing.T, withCA bool, callerCIDR string) *tunnelRig {
	return newTunnelRigFor(t, withCA, config.Caller{Name: "app", CIDRs: []string{callerCIDR}})
}

func newTunnelRigFor(t *testing.T, withCA bool, caller config.Caller, extraConnectorYAML ...string) *tunnelRig {
	t.Helper()
	return buildRig(t, rigOpts{withCA: withCA, caller: caller, files: func(host string) map[string]string {
		return map[string]string{"key.yaml": "name: key\nmatch: {host: " + host + ", path_prefix: /key}\nprovider: wlc\nref: {path: prod/token}\ninject: {type: header, header: X-Api-Key}\ncallers: [app]\n" + strings.Join(extraConnectorYAML, "")}
	}})
}

// newTunnelRigWith builds a rig whose connectors are the given (file name, YAML) pairs; the text
// HOST in the YAML stands for the upstream's host:port.
func newTunnelRigWith(t *testing.T, caller config.Caller, nameAndYAML ...string) *tunnelRig {
	t.Helper()
	return buildRig(t, rigOpts{caller: caller, files: func(host string) map[string]string {
		m := map[string]string{}
		for i := 0; i+1 < len(nameAndYAML); i += 2 {
			m[nameAndYAML[i]] = strings.ReplaceAll(nameAndYAML[i+1], "HOST", host)
		}
		return m
	}})
}

// newTunnelRigReal talks to a plain upstream at hostport through the gateway's real transport (with
// its address policy), optionally letting the connector reach internal addresses.
func newTunnelRigReal(t *testing.T, caller config.Caller, hostport string, allowInternal bool) *tunnelRig {
	t.Helper()
	return buildRig(t, rigOpts{caller: caller, realTransport: true, upstreamHost: hostport, files: func(host string) map[string]string {
		y := "name: key\nmatch: {host: " + host + ", path_prefix: /key}\nprovider: wlc\nref: {path: prod/token}\ninject: {type: header, header: X-Api-Key}\nupstream_scheme: http\nallow_plaintext: true\ncallers: [app]\n"
		if allowInternal {
			y += "allow_internal_upstream: true\n"
		}
		return map[string]string{"key.yaml": y}
	}})
}

type rigOpts struct {
	withCA        bool
	caller        config.Caller
	files         func(upstreamHost string) map[string]string
	realTransport bool   // use the gateway's own transport instead of one that trusts the test upstream
	upstreamHost  string // connectors target this host:port instead of the rig's own upstream
	tunnelLife    time.Duration
}

func buildRig(t *testing.T, o rigOpts) *tunnelRig {
	t.Helper()
	v := mockSafe()
	t.Cleanup(v.Close)
	r := &tunnelRig{seen: make(chan http.Header, 8)}
	r.upstream = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		r.seen <- req.Header.Clone()
		fmt.Fprint(w, "upstream-ok "+req.URL.Path)
	}))
	t.Cleanup(r.upstream.Close)
	r.host = strings.TrimPrefix(r.upstream.URL, "https://")
	host := r.host
	if o.upstreamHost != "" {
		host = o.upstreamHost
		r.host = host
	}

	dir := t.TempDir()
	for name, y := range o.files(host) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(y), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	cfg := &config.Config{
		Callers:   []config.Caller{o.caller},
		Providers: []config.ProviderConfig{{Name: "wlc", Type: "workloadcreds"}},
	}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	br := broker.New()
	p, err := provider.New("workloadcreds", "wlc", map[string]any{"site_id": "site1", "api_url": v.URL + "/site", "token": "pat"})
	if err != nil {
		t.Fatal(err)
	}
	br.Add(p, broker.Policy{})
	conns, err := connector.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	al, _ := audit.Open("")

	r.approvals = approval.New()
	h := &proxy.Handler{Cfg: cfg, Connectors: conns, Broker: br, Audit: al, Limits: app.ConnectorLimits(conns, cfg.FleetSize), Approvals: r.approvals}
	h.TunnelMaxLife = o.tunnelLife
	if !o.realTransport {
		h.Transport = r.upstream.Client().Transport
	}
	if o.withCA {
		certPEM, keyPEM, err := mitm.Generate([]string{"example.test", "127.0.0.1"}, 30) // the rig reaches its upstream by address
		if err != nil {
			t.Fatal(err)
		}
		cp, kp, err := mitm.WriteFiles(t.TempDir(), certPEM, keyPEM)
		if err != nil {
			t.Fatal(err)
		}
		if r.ca, err = mitm.Load(cp, kp); err != nil {
			t.Fatal(err)
		}
		h.CA = r.ca
		r.caPool = x509.NewCertPool()
		r.caPool.AppendCertsFromPEM(certPEM)
	}
	r.gw = httptest.NewServer(h)
	t.Cleanup(r.gw.Close)
	return r
}

// client speaks HTTPS through the gateway using CONNECT and trusts only the gateway CA.
func (r *tunnelRig) client() *http.Client {
	pu, _ := url.Parse(r.gw.URL)
	return &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{
		Proxy: http.ProxyURL(pu), TLSClientConfig: &tls.Config{RootCAs: r.caPool}, DisableKeepAlives: true,
	}}
}

// rawConnect sends a CONNECT and returns the status line.
func (r *tunnelRig) rawConnect(t *testing.T, target string) (string, net.Conn) {
	c, err := net.Dial("tcp", strings.TrimPrefix(r.gw.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	c.SetDeadline(time.Now().Add(10 * time.Second))
	fmt.Fprintf(c, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", target, target)
	line, _ := bufio.NewReader(c).ReadString('\n')
	return strings.TrimSpace(line), c
}

func TestConnectInjectsCredentialIntoHTTPS(t *testing.T) {
	r := newTunnelRig(t, true, "127.0.0.0/8")
	req, _ := http.NewRequest("GET", r.upstream.URL+"/key/things", nil)
	req.Header.Set("Authorization", "Bearer client-smuggled")
	resp, err := r.client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 || string(body) != "upstream-ok /key/things" {
		t.Fatalf("status %d body %q", resp.StatusCode, body)
	}
	h := <-r.seen
	if h.Get("X-Api-Key") != "wlc-key" {
		t.Fatalf("credential not injected: %v", h)
	}
	if h.Get("Authorization") != "" {
		t.Fatalf("client-supplied credential reached the upstream: %v", h)
	}
}

func TestConnectRefusedWithoutMITM(t *testing.T) {
	r := newTunnelRig(t, false, "127.0.0.0/8")
	if line, c := r.rawConnect(t, r.host); !strings.Contains(line, "501") {
		t.Fatalf("want 501, got %q", line)
	} else {
		c.Close()
	}
}

func TestConnectDeniedForUnknownHostAndUnauthorizedCaller(t *testing.T) {
	r := newTunnelRig(t, true, "127.0.0.0/8")
	if line, c := r.rawConnect(t, "nothing.example.test:443"); !strings.Contains(line, "403") {
		t.Fatalf("unknown host: %q", line)
	} else {
		c.Close()
	}
	bad := newTunnelRig(t, true, "10.9.9.0/24") // loopback caller is not in the allowed range
	line, c := bad.rawConnect(t, bad.host)
	defer c.Close()
	if !strings.Contains(line, "403") {
		t.Fatalf("unauthorized caller: %q", line)
	}
}

func TestConnectRejectsMismatchedSNI(t *testing.T) {
	r := newTunnelRig(t, true, "127.0.0.0/8")
	line, c := r.rawConnect(t, r.host)
	defer c.Close()
	if !strings.Contains(line, "200") {
		t.Fatalf("tunnel not established: %q", line)
	}
	tc := tls.Client(c, &tls.Config{ServerName: "other.example.test", RootCAs: r.caPool})
	if err := tc.Handshake(); err == nil {
		t.Fatal("handshake for a different host's SNI must fail")
	}
}

func TestConnectEnforcesConnectorPathInsideTunnel(t *testing.T) {
	r := newTunnelRig(t, true, "127.0.0.0/8")
	resp, err := r.client().Get(r.upstream.URL + "/not-the-prefix")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 403 {
		t.Fatalf("path outside connector prefix got %d", resp.StatusCode)
	}
	select {
	case h := <-r.seen:
		t.Fatalf("request reached upstream without a connector: %v", h)
	case <-time.After(200 * time.Millisecond):
	}
}

func TestNameConstrainedCALimitsWhatItCanIssue(t *testing.T) {
	certPEM, keyPEM, err := mitm.Generate([]string{"*.example.test"}, 30)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	cp, kp, _ := mitm.WriteFiles(dir, certPEM, keyPEM)
	ca, err := mitm.Load(cp, kp)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(certPEM)
	verify := func(host string) error {
		lc, err := ca.Leaf(host)
		if err != nil {
			return err
		}
		_, err = lc.Leaf.Verify(x509.VerifyOptions{Roots: pool, DNSName: host, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}})
		return err
	}
	if err := verify("api.example.test"); err != nil {
		t.Fatalf("permitted host should verify: %v", err)
	}
	if err := verify("evil.com"); err == nil {
		t.Fatal("CA issued a certificate that verifies for a host outside its name constraints")
	}
	if _, _, err := mitm.WriteFiles(dir, certPEM, keyPEM); err == nil {
		t.Fatal("WriteFiles must refuse to overwrite an existing CA")
	}
	if _, _, err := mitm.Generate(nil, 30); err == nil {
		t.Fatal("a CA with no permitted domains must be refused")
	}
}

// The generated CA must not be usable for anything but DNS names under the permitted domains: an
// IP-address host is not covered by a DNS-only name constraint unless the CA also excludes IP ranges.
func TestGeneratedCAExcludesIPAddressHosts(t *testing.T) {
	certPEM, keyPEM, err := mitm.Generate([]string{"example.test"}, 30)
	if err != nil {
		t.Fatal(err)
	}
	cp, kp, _ := mitm.WriteFiles(t.TempDir(), certPEM, keyPEM)
	ca, err := mitm.Load(cp, kp)
	if err != nil {
		t.Fatal(err)
	}
	if !ca.NameConstrained() {
		t.Fatal("a generated CA must report itself name-constrained")
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(certPEM)
	lc, err := ca.Leaf("10.1.2.3")
	if err != nil {
		return // refusing to issue for an IP is just as good
	}
	if _, err := lc.Leaf.Verify(x509.VerifyOptions{Roots: pool, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}); err == nil {
		t.Fatal("a certificate for an IP-address host verifies under a CA that should exclude IP names")
	}
}

func TestUnconstrainedCAIsReported(t *testing.T) {
	// a CA made without the constraints (as an operator's own might be)
	dir := t.TempDir()
	cp, kp := makeUnconstrainedCA(t, dir)
	ca, err := mitm.Load(cp, kp)
	if err != nil {
		t.Fatal(err)
	}
	if ca.NameConstrained() {
		t.Fatal("an unconstrained CA must not report itself constrained")
	}
}
