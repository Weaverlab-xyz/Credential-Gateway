package e2e

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"

	"github.com/Weaverlab-xyz/Credential-Gateway/internal/config"
	"github.com/Weaverlab-xyz/Credential-Gateway/internal/deviceagent"
	"github.com/Weaverlab-xyz/Credential-Gateway/internal/spiffe"
	"github.com/Weaverlab-xyz/Credential-Gateway/internal/spiffe/spiffetest"
)

// mcpServer is a minimal streamable HTTP MCP server: JSON for initialize, server-sent events for the rest.
func mcpServer(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	var m struct {
		ID     json.RawMessage
		Method string
	}
	_ = json.NewDecoder(r.Body).Decode(&m)
	if m.Method == "initialize" {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Mcp-Session-Id", "s1")
		fmt.Fprintf(w, "{\"jsonrpc\":\"2.0\",\n \"id\":%s,\"result\":{\"protocolVersion\":\"2025-06-18\"}}", m.ID)
		return
	}
	if r.Header.Get("Mcp-Session-Id") != "s1" || r.Header.Get("Mcp-Protocol-Version") != "2025-06-18" {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	if len(m.ID) == 0 {
		w.WriteHeader(http.StatusAccepted)
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	fmt.Fprintf(w, "data: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/progress\"}\n\ndata: {\"jsonrpc\":\"2.0\",\"id\":%s,\ndata: \"result\":{\"tools\":[]}}\n\n", m.ID)
}

// signInRig is an identity provider with a sign-in page that approves at once and insists on PKCE.
type signInRig struct {
	oauthRig
	life    time.Duration
	pages   atomic.Int32 // sign-in pages shown
	badness atomic.Value // string: what a client did wrong
}

func newSignIn(t *testing.T) *signInRig {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	s := &signInRig{oauthRig: oauthRig{key: key}, life: time.Hour}
	var challenge, redirect string
	mux := http.NewServeMux()
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	s.iss = srv.URL
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"issuer": s.iss, "jwks_uri": s.iss + "/keys", "authorization_endpoint": s.iss + "/authorize", "token_endpoint": s.iss + "/token"})
	})
	mux.HandleFunc("/keys", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &key.PublicKey, KeyID: "k1", Algorithm: "RS256", Use: "sig"}}})
	})
	mux.HandleFunc("/authorize", func(w http.ResponseWriter, r *http.Request) {
		s.pages.Add(1)
		q := r.URL.Query()
		if q.Get("code_challenge_method") != "S256" || q.Get("resource") != "" || !strings.Contains(q.Get("scope"), "api://gw/mcp.access") {
			s.badness.Store("authorize: " + r.URL.RawQuery)
		}
		challenge, redirect = q.Get("code_challenge"), q.Get("redirect_uri")
		http.Redirect(w, r, redirect+"/?"+url.Values{"code": {"c1"}, "state": {q.Get("state")}}.Encode(), http.StatusFound)
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		if r.Form.Get("grant_type") == "authorization_code" {
			sum := sha256.Sum256([]byte(r.Form.Get("code_verifier")))
			if base64.RawURLEncoding.EncodeToString(sum[:]) != challenge || r.Form.Get("redirect_uri") != redirect || r.Form.Get("client_id") != "agent-app" {
				s.badness.Store("token: " + r.Form.Encode())
				http.Error(w, "{}", http.StatusBadRequest)
				return
			}
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"access_token": s.token(t, "alice"), "refresh_token": "r1", "token_type": "Bearer", "expires_in": int(s.life.Seconds())})
	})
	return s
}

func (s *signInRig) client(t *testing.T) *deviceagent.SignIn {
	return &deviceagent.SignIn{Issuer: s.iss, ClientID: "agent-app", Scopes: []string{"api://gw/mcp.access"}, Logf: t.Logf, Open: func(u string) error {
		go func() {
			if resp, err := http.Get(u); err == nil {
				resp.Body.Close()
			}
		}()
		return nil
	}}
}

type agentRig struct {
	*reverseRig
	*signInRig
	dom   *spiffetest.Domain
	wl    *spiffetest.WorkloadAPI
	roots *x509.CertPool
	mu    sync.Mutex
	certs []string // serial number of the client certificate on each request
}

func newAgentRig(t *testing.T) *agentRig {
	t.Helper()
	t.Cleanup(spiffe.Reset)
	a := &agentRig{signInRig: newSignIn(t), dom: spiffetest.NewDomain(t, "example.org"), wl: spiffetest.NewWorkloadAPI(t)}
	a.reverseRig = setupReverse(t, func(c *config.Config) {
		c.Spiffe = &config.SpiffeConfig{TrustDomains: []config.SpiffeTrustDomain{{Name: a.dom.Name, BundleFile: a.dom.WriteBundle(t, t.TempDir())}}}
		c.Callers = []config.Caller{{Name: "agent",
			Spiffe: &config.SpiffeMatch{IDPrefix: []string{"spiffe://example.org/device/"}},
			JWT:    &config.JWTMatch{Issuer: a.iss, Audience: "gateway-mcp", Subject: []string{"alice"}}}}
	})
	a.get(t, "/pathfinder/warmup", "", nil) // builds the matcher, and with it the SPIFFE authority
	inner := a.gw.Config.Handler
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		serial := "none"
		if len(r.TLS.PeerCertificates) > 0 {
			serial = r.TLS.PeerCertificates[0].SerialNumber.String()
		}
		a.mu.Lock()
		a.certs = append(a.certs, serial)
		a.mu.Unlock()
		inner.ServeHTTP(w, r)
	}))
	srv.EnableHTTP2 = true
	srv.TLS = &tls.Config{ClientAuth: tls.VerifyClientCertIfGiven, ClientCAs: spiffe.Current().ClientCAs(nil)}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	a.gw = srv
	a.roots = x509.NewCertPool()
	a.roots.AddCert(srv.Certificate())
	return a
}

func (a *agentRig) bridge(t *testing.T) *deviceagent.Bridge {
	t.Helper()
	d, err := deviceagent.NewDevice(context.Background(), a.wl.Addr(), "", a.roots)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(d.Close)
	return &deviceagent.Bridge{URL: a.gw.URL + "/pathfinder/rpc", Device: d, Tokens: a.client(t), Logf: t.Logf}
}

func TestTheDeviceAgentRelaysMCPWithBothProofs(t *testing.T) {
	a := newAgentRig(t)
	first := a.wl.Push(t, a.dom, "/device/laptop-1")
	b := a.bridge(t)

	in, toAgent := io.Pipe()
	fromAgent, out := io.Pipe()
	ended := make(chan error, 1)
	go func() { ended <- b.Run(context.Background(), in, out); out.Close() }()
	lines := bufio.NewScanner(fromAgent)
	next := func() string {
		t.Helper()
		if !lines.Scan() {
			t.Fatal("the agent stopped answering")
		}
		return lines.Text()
	}
	say := func(s string) { fmt.Fprintln(toAgent, s) }

	say(`{"jsonrpc":"2.0","id":"a","method":"initialize","params":{}}`)
	if got := next(); got != `{"jsonrpc":"2.0","id":"a","result":{"protocolVersion":"2025-06-18"}}` {
		t.Fatalf("initialize: %s", got)
	}
	say(`{"jsonrpc":"2.0","method":"notifications/initialized"}`)
	list := func(id int) {
		t.Helper()
		say(fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"method":"tools/list"}`, id))
		if got := next(); got != `{"jsonrpc":"2.0","method":"notifications/progress"}` {
			t.Fatalf("the server's own message comes first: %s", got)
		}
		if got := next(); got != fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"result":{"tools":[]}}`, id) {
			t.Fatalf("tools/list: %s", got)
		}
	}
	list(1)
	<-a.seen // the warm-up is refused at the gateway, so this is initialize
	if got := <-a.seen; got.Header.Get("Authorization") != "Bearer wlc-key" {
		t.Errorf("the MCP server must see the Safe's token only: %q", got.Header.Get("Authorization"))
	}

	// SPIRE renews the SVID: new calls must use it, not a connection opened with the old one.
	second := a.wl.Push(t, a.dom, "/device/laptop-1")
	stop := make(chan struct{})
	defer close(stop)
	go func() { // the upstream blocks when nobody takes what it has seen
		for {
			select {
			case <-a.seen:
			case <-stop:
				return
			}
		}
	}()
	var used string
	for id := 2; id < 100 && used != second.SerialNumber.String(); id++ {
		time.Sleep(20 * time.Millisecond)
		list(id)
		a.mu.Lock()
		used = a.certs[len(a.certs)-1]
		a.mu.Unlock()
	}
	if used != second.SerialNumber.String() || used == first.SerialNumber.String() {
		t.Fatalf("calls still present the old SVID: %s", used)
	}
	toAgent.Close()
	if err := <-ended; err != nil {
		t.Fatal(err)
	}
	if n := a.pages.Load(); n != 1 {
		t.Errorf("one sign-in should be enough, %d pages were shown", n)
	}
	if bad := a.badness.Load(); bad != nil {
		t.Error(bad)
	}
	log, _ := os.ReadFile(a.audit)
	if !strings.Contains(string(log), `"subject":"alice","spiffe_id":"spiffe://example.org/device/laptop-1"`) {
		t.Errorf("the audit log must name the person and the device:\n%s", log)
	}
}

func TestAPersonOnAnUnprovenDeviceIsRefusedNotSentToSignIn(t *testing.T) {
	a := newAgentRig(t)
	a.wl.Push(t, a.dom, "/server/db-1") // enrolled, but not as a user's device
	err := a.bridge(t).Check(context.Background())
	if err == nil || !strings.Contains(err.Error(), "device is not recognised") {
		t.Fatalf("got %v", err)
	}
	log, _ := os.ReadFile(a.audit)
	if !strings.Contains(string(log), "the device did not prove its SPIFFE ID") {
		t.Errorf("the audit log should say why:\n%s", log)
	}
	a.wl.Push(t, a.dom, "/device/laptop-1")
	if err := a.bridge(t).Check(context.Background()); err != nil {
		t.Fatalf("the same person on an enrolled device: %v", err)
	}
}

func TestAnExpiringSignInIsRefreshedWithoutABrowser(t *testing.T) {
	s := newSignIn(t)
	s.life = time.Second // within the client's expiry margin, so every token is due for renewal at once
	c := s.client(t)
	for range 3 {
		if _, err := c.Token(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	if n := s.pages.Load(); n != 1 {
		t.Fatalf("%d sign-in pages", n)
	}
}
