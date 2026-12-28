package e2e

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Weaverlab-xyz/Credential-Gateway/internal/audit"
	"github.com/Weaverlab-xyz/Credential-Gateway/internal/broker"
	"github.com/Weaverlab-xyz/Credential-Gateway/internal/config"
	"github.com/Weaverlab-xyz/Credential-Gateway/internal/connector"
	"github.com/Weaverlab-xyz/Credential-Gateway/internal/provider"
	"github.com/Weaverlab-xyz/Credential-Gateway/internal/proxy"
)

// refreshRig has a Safe whose value can be rotated and a destination that accepts only the current one.
type refreshRig struct {
	gw      *httptest.Server
	current atomic.Value // what the Safe holds
	accept  atomic.Value // what the destination accepts
	hits    atomic.Int32 // requests that reached the destination
	bodies  chan string
}

func setupRefresh(t *testing.T, name, extra string) *refreshRig {
	t.Helper()
	t.Setenv("AGENT_TOKEN", "agent-secret-0123456789")
	rr := &refreshRig{bodies: make(chan string, 8)}
	rr.current.Store("old-token")
	rr.accept.Store("old-token")
	safe := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/site/site1/wlc/static/token" {
			w.WriteHeader(404)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"secret": map[string]any{"password": rr.current.Load().(string)}, "metadata": map[string]any{"version": 1}})
	}))
	t.Cleanup(safe.Close)
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rr.hits.Add(1)
		b, _ := io.ReadAll(r.Body)
		if r.Header.Get("Authorization") != "Bearer "+rr.accept.Load().(string) {
			w.WriteHeader(401)
			return
		}
		rr.bodies <- string(b)
		_, _ = io.WriteString(w, "ok")
	}))
	t.Cleanup(up.Close)
	host := strings.TrimPrefix(up.URL, "http://")
	dir := t.TempDir()
	y := "name: " + name + "\nmatch: {host: " + host + ", path_prefix: /mcp}\nprovider: wlc\nref: {path: prod/token}\ninject: {type: bearer}\nupstream_scheme: http\nallow_plaintext: true\nallow_internal_upstream: true\ncallers: [agent]\nreverse: {enabled: true, path: /r, upstream_path: /mcp}\n" + extra
	_ = os.WriteFile(filepath.Join(dir, name+".yaml"), []byte(y), 0o600)
	cfg := &config.Config{Callers: []config.Caller{{Name: "agent", TokenEnv: "AGENT_TOKEN"}}, Providers: []config.ProviderConfig{{Name: "wlc", Type: "workloadcreds"}}}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	br := broker.New()
	p, err := provider.New("workloadcreds", "wlc", map[string]any{"site_id": "site1", "api_url": safe.URL + "/site", "token": "pat"})
	if err != nil {
		t.Fatal(err)
	}
	br.Add(p, broker.Policy{})
	conns, err := connector.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	al, _ := audit.Open(filepath.Join(t.TempDir(), "audit.jsonl"))
	t.Cleanup(func() { al.Close() })
	h := &proxy.Handler{Cfg: cfg, Connectors: conns, Broker: br, Audit: al, Policies: map[string]broker.Policy{name: {TTL: time.Hour}}}
	rr.gw = httptest.NewServer(http.HandlerFunc(h.ServeReverse))
	t.Cleanup(rr.gw.Close)
	return rr
}

func (rr *refreshRig) do(t *testing.T, method, path, body string) int {
	t.Helper()
	req, _ := http.NewRequest(method, rr.gw.URL+path, strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer agent-secret-0123456789")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, resp.Body)
	return resp.StatusCode
}

func (rr *refreshRig) rotate(to string) { rr.current.Store(to); rr.accept.Store(to) }

func TestRefreshOn401RetriesOnceWithTheRotatedValue(t *testing.T) {
	rr := setupRefresh(t, "rot1", "refresh_on_401: true\n")
	if s := rr.do(t, "POST", "/r/x", "hello"); s != 200 {
		t.Fatalf("first: %d", s)
	}
	<-rr.bodies
	rr.rotate("new-token") // the cached value is now stale
	if s := rr.do(t, "POST", "/r/x", "again"); s != 200 {
		t.Fatalf("a rotated token should be picked up and the request retried: %d", s)
	}
	if b := <-rr.bodies; b != "again" {
		t.Fatalf("the retry must carry the same body: %q", b)
	}
}

func TestRefreshOn401IsOptIn(t *testing.T) {
	rr := setupRefresh(t, "rot2", "")
	rr.do(t, "GET", "/r/x", "")
	<-rr.bodies
	rr.rotate("new-token")
	if s := rr.do(t, "GET", "/r/x", ""); s != 401 {
		t.Fatalf("without the option the 401 goes back to the caller: %d", s)
	}
	if n := rr.hits.Load(); n != 2 {
		t.Fatalf("one request each: %d", n)
	}
}

func TestRefreshOn401DoesNotRetryAnUnchangedValue(t *testing.T) {
	rr := setupRefresh(t, "rot3", "refresh_on_401: true\n")
	rr.do(t, "GET", "/r/x", "")
	<-rr.bodies
	rr.accept.Store("something-else") // the destination rejects it, but the Safe did not change
	before := rr.hits.Load()
	if s := rr.do(t, "GET", "/r/x", ""); s != 401 {
		t.Fatalf("%d", s)
	}
	if n := rr.hits.Load() - before; n != 1 {
		t.Fatalf("an unchanged value must not be sent again: %d requests", n)
	}
}

func TestRefreshOn401SkipsABodyTooLargeToHold(t *testing.T) {
	rr := setupRefresh(t, "rot4", "refresh_on_401: true\n")
	rr.do(t, "GET", "/r/x", "")
	<-rr.bodies
	rr.rotate("new-token")
	before := rr.hits.Load()
	if s := rr.do(t, "POST", "/r/x", strings.Repeat("a", 70<<10)); s != 401 {
		t.Fatalf("a body that cannot be replayed is not retried: %d", s)
	}
	if n := rr.hits.Load() - before; n != 1 {
		t.Fatalf("%d", n)
	}
}

func TestRefreshOn401HasACooldown(t *testing.T) {
	rr := setupRefresh(t, "rot5", "refresh_on_401: true\n")
	rr.do(t, "GET", "/r/x", "")
	<-rr.bodies
	rr.rotate("new-token")
	if s := rr.do(t, "GET", "/r/x", ""); s != 200 {
		t.Fatalf("%d", s)
	}
	<-rr.bodies
	rr.accept.Store("rotated-again") // another rotation within 30s is not chased
	before := rr.hits.Load()
	rr.current.Store("rotated-again")
	if s := rr.do(t, "GET", "/r/x", ""); s != 401 {
		t.Fatalf("a second refresh within the cooldown: %d", s)
	}
	if n := rr.hits.Load() - before; n != 1 {
		t.Fatalf("%d", n)
	}
}
