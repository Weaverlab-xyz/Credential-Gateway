package e2e

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Weaverlab-xyz/Credential-Gateway/internal/app"
	"github.com/Weaverlab-xyz/Credential-Gateway/internal/audit"
	"github.com/Weaverlab-xyz/Credential-Gateway/internal/config"
	"github.com/Weaverlab-xyz/Credential-Gateway/internal/metrics"
	"github.com/Weaverlab-xyz/Credential-Gateway/internal/provider"
)

func rateLimitedSafe(t *testing.T, hits *atomic.Int32) *httptest.Server {
	t.Helper()
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Retry-After", "120")
		w.WriteHeader(http.StatusTooManyRequests)
	}))
	t.Cleanup(s.Close)
	return s
}

func buildState(t *testing.T, safeURL string, mutate func(*config.Config)) (*app.State, string) {
	t.Helper()
	dir := t.TempDir()
	connDir := filepath.Join(dir, "connectors")
	if err := os.Mkdir(connDir, 0o700); err != nil {
		t.Fatal(err)
	}
	y := "name: c\nmatch: {host: upstream.test}\nprovider: wlc\nref: {path: prod/token}\ninject: {type: header, header: X-Key}\nupstream_scheme: http\nallow_plaintext: true\ncallers: [proxyapp]\n"
	if err := os.WriteFile(filepath.Join(connDir, "c.yaml"), []byte(y), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{
		Connectors: connDir,
		// AppID only exists on the CCP endpoint, so the proxy needs its own caller (as the docs say).
		Callers: []config.Caller{{Name: "app", AppID: "billing", CIDRs: []string{"127.0.0.0/8"}}, {Name: "proxyapp", CIDRs: []string{"127.0.0.0/8"}}},
		Providers: []config.ProviderConfig{{Name: "wlc", Type: "workloadcreds",
			Options: map[string]any{"site_id": "s1", "api_url": safeURL + "/site", "token": "pat"}}},
		Accounts: []config.CCPAccount{{Safe: "Prod", Object: "tok", Provider: "wlc", Ref: map[string]string{"path": "prod/token"}, Callers: []string{"app"}}},
	}
	if mutate != nil {
		mutate(cfg)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	auditPath := filepath.Join(dir, "audit.jsonl")
	al, err := audit.Open(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = al.Close() })
	st, err := app.Build(cfg, al)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(st.Broker.Close)
	return st, auditPath
}

// reply is the part of an HTTP response these tests look at.
type reply struct {
	status     int
	retryAfter string
}

func retryAfterSeconds(t *testing.T, r reply) int {
	t.Helper()
	n, err := strconv.Atoi(r.retryAfter)
	if err != nil {
		t.Fatalf("a throttled response must carry a numeric Retry-After, got %q", r.retryAfter)
	}
	return n
}

func TestARateLimitingSafeGivesClientsRetryAfterAndIsLeftAlone(t *testing.T) {
	var hits atomic.Int32
	safe := rateLimitedSafe(t, &hits)
	st, auditPath := buildState(t, safe.URL, nil)
	before := metrics.Default.Value("ccgateway_safe_limiter_events_total", "safe", "wlc", "event", "upstream_429")

	proxy := httptest.NewServer(st.Proxy)
	defer proxy.Close()
	pu, _ := url.Parse(proxy.URL)
	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(pu)}, Timeout: 10 * time.Second}
	viaProxy := func() reply {
		resp, err := client.Get("http://upstream.test/x")
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		return reply{resp.StatusCode, resp.Header.Get("Retry-After")}
	}

	// The Safe says 429 with Retry-After: 120. The client must be told to back off, not get a generic 502.
	resp := viaProxy()
	if resp.status != 503 {
		t.Fatalf("a throttled request must be 503, got %d", resp.status)
	}
	if ra := retryAfterSeconds(t, resp); ra < 120 || ra > 150 {
		t.Fatalf("Retry-After should be the Safe's 120s plus a little jitter, got %d", ra)
	}
	if hits.Load() != 1 {
		t.Fatalf("the Safe should have been asked once, got %d", hits.Load())
	}

	// During the cooldown the gateway must not keep hitting a Safe that said stop, on either surface.
	for i := 0; i < 8; i++ {
		if r := viaProxy(); r.status != 503 || retryAfterSeconds(t, r) < 100 {
			t.Fatalf("request %d during the cooldown: %d", i, r.status)
		}
	}
	ccp := httptest.NewServer(st.CCP)
	defer ccp.Close()
	for i := 0; i < 4; i++ {
		resp, err := http.Get(ccp.URL + "/AIMWebService/api/Accounts?AppID=billing&Safe=Prod&Object=tok")
		if err != nil {
			t.Fatal(err)
		}
		r := reply{resp.StatusCode, resp.Header.Get("Retry-After")}
		resp.Body.Close()
		if r.status != 503 || retryAfterSeconds(t, r) < 100 {
			t.Fatalf("CCP request %d during the cooldown: %d", i, r.status)
		}
	}
	if hits.Load() != 1 {
		t.Fatalf("the gateway hammered a rate-limiting Safe: %d requests reached it", hits.Load())
	}

	// It is visible: outcomes in the audit log, counters in the metrics.
	b, _ := os.ReadFile(auditPath)
	if strings.Count(string(b), `"outcome":"throttled"`) < 13 {
		t.Fatalf("throttled requests should be audited:\n%s", b)
	}
	if got := metrics.Default.Value("ccgateway_safe_limiter_events_total", "safe", "wlc", "event", "upstream_429") - before; got != 1 {
		t.Fatalf("one upstream 429 should be counted, got %d", got)
	}
	if metrics.Default.Value("ccgateway_safe_limiter_events_total", "safe", "wlc", "event", "throttled") < 12 {
		t.Fatal("refused requests should be counted as throttled")
	}
	if cd := st.Limiters["wlc"].Stats().Cooldown; cd < 100*time.Second {
		t.Fatalf("the cooldown should be visible, got %v", cd)
	}
}

func TestFleetSizeDividesTheBudgetAcrossInstances(t *testing.T) {
	var hits atomic.Int32
	safe := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		fmt.Fprint(w, `{"secret":{"password":"pw"},"metadata":{"version":1}}`)
	}))
	defer safe.Close()
	// The fleet may make 40 calls/s in total across 4 instances: this instance gets 10/s.
	st, _ := buildState(t, safe.URL, func(c *config.Config) {
		c.FleetSize = 4
		c.Providers[0].RateLimitRPS = 40
	})
	start := time.Now()
	for i := 0; i < 14; i++ { // a burst of 10, then four more at 10/s
		if _, err := st.Broker.Get(context.Background(), "wlc", provider.Ref{"path": "prod/token"}); err != nil {
			t.Fatal(err)
		}
	}
	el := time.Since(start)
	if el < 300*time.Millisecond {
		t.Fatalf("14 calls took %v: this instance used more than its 10/s share of a 40/s fleet budget", el)
	}
	if st.Limiters["wlc"].Stats().Waited < 3 {
		t.Fatalf("calls beyond the burst should have been paced: %+v", st.Limiters["wlc"].Stats())
	}
}

func TestWithoutABudgetNothingIsPaced(t *testing.T) {
	safe := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"secret":{"password":"pw"},"metadata":{"version":1}}`)
	}))
	defer safe.Close()
	st, _ := buildState(t, safe.URL, nil)
	start := time.Now()
	for i := 0; i < 50; i++ {
		if _, err := st.Broker.Get(context.Background(), "wlc", provider.Ref{"path": "prod/token"}); err != nil {
			t.Fatal(err)
		}
	}
	if time.Since(start) > 2*time.Second || st.Limiters["wlc"].Stats().Waited != 0 {
		t.Fatalf("with no rate_limit_rps the gateway must not slow requests: %+v", st.Limiters["wlc"].Stats())
	}
}
