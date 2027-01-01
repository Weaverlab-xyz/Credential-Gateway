package e2e

import (
	"bufio"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Weaverlab-xyz/Credential-Gateway/internal/audit"
	"github.com/Weaverlab-xyz/Credential-Gateway/internal/broker"
	"github.com/Weaverlab-xyz/Credential-Gateway/internal/config"
	"github.com/Weaverlab-xyz/Credential-Gateway/internal/connector"
	"github.com/Weaverlab-xyz/Credential-Gateway/internal/metrics"
	"github.com/Weaverlab-xyz/Credential-Gateway/internal/provider"
	"github.com/Weaverlab-xyz/Credential-Gateway/internal/proxy"
)

type reverseRig struct {
	gw    *httptest.Server
	seen  chan *http.Request
	audit string
	// release lets the /mcp/sse upstream finish its stream.
	release chan struct{}
}

func setupReverse(t *testing.T, extraCfg func(*config.Config)) *reverseRig {
	t.Helper()
	return setupReverseWith(t, extraCfg, nil)
}

// setupReverseWith also runs post after validation, so a test can set limits (a stream idle timeout of
// 50ms) that the configuration would refuse.
func setupReverseWith(t *testing.T, extraCfg, post func(*config.Config)) *reverseRig {
	t.Helper()
	t.Setenv("AGENT_TOKEN", "agent-secret-0123456789")
	v := mockSafe()
	t.Cleanup(v.Close)
	rr := &reverseRig{seen: make(chan *http.Request, 16), audit: filepath.Join(t.TempDir(), "audit.jsonl"), release: make(chan struct{})}
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rr.seen <- r.Clone(r.Context())
		switch r.URL.Path {
		case "/mcp/sse":
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = io.WriteString(w, "data: one\n\n")
			w.(http.Flusher).Flush()
			select {
			case <-rr.release:
				_, _ = io.WriteString(w, "data: two\n\n")
			case <-r.Context().Done():
			}
		case "/mcp/rpc":
			mcpServer(w, r)
		case "/mcp/auth":
			w.Header().Set("WWW-Authenticate", `Bearer resource_metadata="https://upstream.example/.well-known/oauth-protected-resource"`)
			w.WriteHeader(http.StatusUnauthorized)
		case "/mcp/move":
			w.Header().Set("Location", "http://"+r.Host+"/mcp/elsewhere?x=1")
			w.WriteHeader(http.StatusFound)
		default:
			_, _ = io.WriteString(w, "pong "+r.URL.RawQuery)
		}
	}))
	t.Cleanup(up.Close)
	host := strings.TrimPrefix(up.URL, "http://")

	dir := t.TempDir()
	common := "match: {host: " + host + ", path_prefix: /mcp}\nprovider: wlc\nref: {path: prod/token}\ninject: {type: bearer}\nupstream_scheme: http\nallow_plaintext: true\nallow_internal_upstream: true\ncallers: [agent]\n"
	_ = os.WriteFile(filepath.Join(dir, "mcp.yaml"), []byte("name: mcp\n"+common+"reverse: {enabled: true, path: /pathfinder, upstream_path: /mcp}\n"), 0o600)
	_ = os.WriteFile(filepath.Join(dir, "plain.yaml"), []byte("name: plain\nmatch: {host: "+host+", path_prefix: /other}\nprovider: wlc\nref: {path: prod/token}\ninject: {type: bearer}\nupstream_scheme: http\nallow_plaintext: true\nallow_internal_upstream: true\ncallers: [agent]\n"), 0o600)

	cfg := &config.Config{
		Callers:   []config.Caller{{Name: "agent", TokenEnv: "AGENT_TOKEN"}},
		Providers: []config.ProviderConfig{{Name: "wlc", Type: "workloadcreds"}},
	}
	if extraCfg != nil {
		extraCfg(cfg)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	if post != nil {
		post(cfg)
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
	al, _ := audit.Open(rr.audit)
	t.Cleanup(func() { al.Close() })
	h := &proxy.Handler{Cfg: cfg, Connectors: conns, Broker: br, Audit: al}
	rr.gw = httptest.NewServer(http.HandlerFunc(h.ServeReverse))
	t.Cleanup(rr.gw.Close)
	return rr
}

func (rr *reverseRig) get(t *testing.T, path, token string, hdr map[string]string) (int, http.Header, string) {
	t.Helper()
	req, _ := http.NewRequest("GET", rr.gw.URL+path, nil)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	c := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, resp.Header, string(b)
}

func TestReverseInjectsTheUpstreamTokenAndHidesTheClientSide(t *testing.T) {
	rr := setupReverse(t, nil)
	status, _, body := rr.get(t, "/pathfinder/ping?q=1", "agent-secret-0123456789", map[string]string{"Cookie": "session=abc", "X-Forwarded-For": "9.9.9.9", "Mcp-Session-Id": "s1"})
	if status != 200 || body != "pong q=1" {
		ab, _ := os.ReadFile(rr.audit)
		t.Fatalf("%d %q\n%s", status, body, ab)
	}
	got := <-rr.seen
	if got.URL.Path != "/mcp/ping" {
		t.Fatalf("the upstream path is the connector's upstream_path plus the rest: %q", got.URL.Path)
	}
	if got.Header.Get("Authorization") != "Bearer wlc-key" {
		t.Fatalf("the Safe's token must be injected, and the agent's own token never forwarded: %q", got.Header.Get("Authorization"))
	}
	if got.Header.Get("Cookie") != "" || got.Header.Get("X-Forwarded-For") != "" {
		t.Fatalf("the client's side of the connection must not reach the upstream: %v", got.Header)
	}
	if got.Header.Get("Mcp-Session-Id") != "s1" {
		t.Fatal("the MCP session header must pass through")
	}
	var b []byte
	for i := 0; i < 40; i++ { // the event is written once the response has been relayed
		if b, _ = os.ReadFile(rr.audit); strings.Contains(string(b), `"outcome":"ok"`) {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !strings.Contains(string(b), `"mode":"reverse"`) || !strings.Contains(string(b), `"caller":"agent"`) || strings.Contains(string(b), "wlc-key") || strings.Contains(string(b), "agent-secret-0123456789") {
		t.Fatalf("audit:\n%s", b)
	}
}

func TestReverseRefusesEveryoneElseTheSameWay(t *testing.T) {
	rr := setupReverse(t, nil)
	var first string
	for name, c := range map[string]struct {
		path, token string
		hdr         map[string]string
	}{
		"no credential":      {"/pathfinder/ping", "", nil},
		"wrong token":        {"/pathfinder/ping", "nope", nil},
		"unknown path":       {"/nothing/ping", "agent-secret-0123456789", nil},
		"not exposed":        {"/other/ping", "agent-secret-0123456789", nil},
		"dot segments":       {"/pathfinder/../other/ping", "agent-secret-0123456789", nil},
		"browser origin":     {"/pathfinder/ping", "agent-secret-0123456789", map[string]string{"Origin": "https://evil.example"}},
		"outside the prefix": {"/pathfinder/../x", "agent-secret-0123456789", nil},
	} {
		status, _, body := rr.get(t, c.path, c.token, c.hdr)
		if status != 403 {
			t.Fatalf("%s: %d", name, status)
		}
		if first == "" {
			first = body
		} else if body != first {
			t.Fatalf("%s: a different answer would tell a stranger what exists: %q vs %q", name, body, first)
		}
	}
	select {
	case r := <-rr.seen:
		t.Fatalf("a refused request reached the upstream: %s", r.URL)
	default:
	}
}

func TestReverseAllowsListedBrowserOrigins(t *testing.T) {
	rr := setupReverse(t, func(c *config.Config) {
		c.Reverse = config.ReverseConfig{Listen: "127.0.0.1:0", Insecure: true, AllowedOrigins: []string{"https://app.example.com"}}
	})
	if status, _, _ := rr.get(t, "/pathfinder/ping", "agent-secret-0123456789", map[string]string{"Origin": "https://app.example.com"}); status != 200 {
		t.Fatalf("a listed origin: %d", status)
	}
	if got := (<-rr.seen).Header.Get("Origin"); got != "" {
		t.Fatalf("the origin check is the gateway's; the upstream must not see it: %q", got)
	}
}

func TestReverseKeepsTheUpstreamsAuthChallengeAndAddressToItself(t *testing.T) {
	rr := setupReverse(t, nil)
	status, hdr, _ := rr.get(t, "/pathfinder/auth", "agent-secret-0123456789", nil)
	if status != 401 || hdr.Get("WWW-Authenticate") != "" {
		t.Fatalf("an upstream challenge would send an MCP client off to authenticate there: %d %v", status, hdr)
	}
	status, hdr, _ = rr.get(t, "/pathfinder/move", "agent-secret-0123456789", nil)
	loc := hdr.Get("Location")
	if status != 302 || !strings.HasSuffix(loc, "/pathfinder/elsewhere?x=1") || strings.Contains(loc, "127.0.0.1:") && !strings.HasPrefix(loc, "http://"+strings.TrimPrefix(rr.gw.URL, "http://")) {
		t.Fatalf("a redirect must lead back through the gateway: %d %q", status, loc)
	}
}

func TestReverseStreamsAndARevokeEndsTheStream(t *testing.T) {
	rr := setupReverse(t, nil)
	req, _ := http.NewRequest("GET", rr.gw.URL+"/pathfinder/sse", nil)
	req.Header.Set("Authorization", "Bearer agent-secret-0123456789")
	resp, err := http.DefaultClient.Do(req) //nolint:bodyclose // closed by the defer below
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.Header.Get("X-Accel-Buffering") != "no" {
		t.Fatal("a stream should ask buffering proxies to stand aside")
	}
	rd := bufio.NewReader(resp.Body)
	line := make(chan string, 1)
	go func() { l, _ := rd.ReadString('\n'); line <- l }()
	select {
	case l := <-line:
		if l != "data: one\n" {
			t.Fatalf("%q", l)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("the first event must arrive while the stream is still open")
	}
	if n := proxy.CloseTunnels("agent"); n != 1 {
		t.Fatalf("a revoke must find the open stream: %d", n)
	}
	done := make(chan struct{})
	go func() { _, _ = io.Copy(io.Discard, resp.Body); close(done) }()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("the stream must end when its caller is revoked")
	}
	close(rr.release)
}

func streamsActive(connector string) float64 {
	var out strings.Builder
	metrics.Default.Expose(&out)
	for _, l := range strings.Split(out.String(), "\n") {
		if strings.HasPrefix(l, `ccgateway_reverse_streams_active{connector="`+connector+`"}`) {
			var v float64
			_, _ = fmt.Sscanf(l[strings.LastIndex(l, " ")+1:], "%g", &v)
			return v
		}
	}
	return 0
}

func endedReason(connector, reason string) bool {
	var out strings.Builder
	metrics.Default.Expose(&out)
	return strings.Contains(out.String(), `ccgateway_reverse_streams_ended_total{connector="`+connector+`",reason="`+reason+`"}`)
}

func openSSE(t *testing.T, rr *reverseRig) *http.Response {
	t.Helper()
	req, _ := http.NewRequest("GET", rr.gw.URL+"/pathfinder/sse", nil)
	req.Header.Set("Authorization", "Bearer agent-secret-0123456789")
	resp, err := http.DefaultClient.Do(req) //nolint:bodyclose // the caller closes it
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { resp.Body.Close() })
	return resp
}

func waitEnded(t *testing.T, resp *http.Response) {
	t.Helper()
	done := make(chan struct{})
	go func() { _, _ = io.Copy(io.Discard, resp.Body); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the stream was not ended")
	}
}

func waitFor(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for i := 0; i < 100; i++ {
		if ok() {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal("timed out waiting for: " + what)
}

func TestReverseIdleTimeoutEndsASilentStream(t *testing.T) {
	rr := setupReverseWith(t, nil, func(c *config.Config) { c.Reverse.StreamIdleTimeout = "200ms" })
	resp := openSSE(t, rr) //nolint:bodyclose // closed by a cleanup in openSSE
	waitFor(t, "the stream to be counted", func() bool { return streamsActive("mcp") >= 1 })
	waitEnded(t, resp)
	waitFor(t, "reason idle", func() bool { return endedReason("mcp", "idle") })
	waitFor(t, "the gauge to return to zero", func() bool { return streamsActive("mcp") == 0 })
	close(rr.release)
}

func TestReverseMaxLifeEndsAStream(t *testing.T) {
	rr := setupReverseWith(t, nil, func(c *config.Config) { c.Reverse.MaxStreamLife = "200ms" })
	resp := openSSE(t, rr) //nolint:bodyclose // closed by a cleanup in openSSE
	waitEnded(t, resp)
	waitFor(t, "reason max_life", func() bool { return endedReason("mcp", "max_life") })
	close(rr.release)
}

func TestReverseRevokeRecordsItsReason(t *testing.T) {
	rr := setupReverse(t, nil)
	resp := openSSE(t, rr) //nolint:bodyclose // closed by a cleanup in openSSE
	waitFor(t, "the stream to be counted", func() bool { return streamsActive("mcp") >= 1 })
	proxy.CloseTunnels("agent")
	waitEnded(t, resp)
	waitFor(t, "reason revoked", func() bool { return endedReason("mcp", "revoked") })
	close(rr.release)
}
