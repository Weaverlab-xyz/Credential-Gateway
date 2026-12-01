package e2e

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Weaverlab-xyz/Credential-Gateway/internal/app"
	"github.com/Weaverlab-xyz/Credential-Gateway/internal/audit"
	"github.com/Weaverlab-xyz/Credential-Gateway/internal/config"
)

// TestConnectorsCacheAccordingToTheirOwnPolicy drives the real proxy against a mock safe
// and counts what the safe actually receives. Three connectors share one secret:
//
//	/a  inherits the Safe default (ttl 1m)
//	/b  cache: ttl off
//	/c  cache: ttl 100ms, conditional
func TestConnectorsCacheAccordingToTheirOwnPolicy(t *testing.T) {
	var valueReads, metaReads atomic.Int32
	version := atomic.Int32{}
	version.Store(1)
	safe := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		v := version.Load()
		switch r.URL.Path {
		case "/site/s1/wlc/static/token":
			valueReads.Add(1)
			fmt.Fprintf(w, `{"secret":{"password":"pw-v%d"},"metadata":{"version":%d}}`, v, v)
		case "/site/s1/wlc/static/token/metadata":
			metaReads.Add(1)
			fmt.Fprintf(w, `{"version":%d}`, v)
		default:
			w.WriteHeader(404)
		}
	}))
	defer safe.Close()

	var mu sync.Mutex
	var injected []string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		injected = append(injected, r.Header.Get("X-Key"))
		mu.Unlock()
		fmt.Fprint(w, "ok")
	}))
	defer upstream.Close()
	host := strings.TrimPrefix(upstream.URL, "http://")

	dir := t.TempDir()
	connDir := filepath.Join(dir, "connectors")
	if err := os.Mkdir(connDir, 0o700); err != nil {
		t.Fatal(err)
	}
	conn := func(file, prefix, cacheBlock string) {
		y := "name: " + file + "\nmatch: {host: " + host + ", path_prefix: " + prefix + "}\nprovider: wlc\nref: {path: prod/token}\n" +
			"inject: {type: header, header: X-Key}\nupstream_scheme: http\nallow_plaintext: true\nallow_internal_upstream: true\ncallers: [app]\n" + cacheBlock
		if err := os.WriteFile(filepath.Join(connDir, file+".yaml"), []byte(y), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	conn("a", "/a", "")
	conn("b", "/b", "cache: {ttl: off}\n")
	conn("c", "/c", "cache: {ttl: 100ms, conditional: true}\n")

	cfg := &config.Config{
		Connectors: connDir,
		Callers:    []config.Caller{{Name: "app", CIDRs: []string{"127.0.0.0/8"}}},
		Providers: []config.ProviderConfig{{Name: "wlc", Type: "workloadcreds", CacheTTL: "1m",
			Options: map[string]any{"site_id": "s1", "api_url": safe.URL + "/site", "token": "pat"}}},
	}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	al, _ := audit.Open("")
	st, err := app.Build(cfg, al)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Broker.Close()
	gw := httptest.NewServer(st.Proxy)
	defer gw.Close()
	pu, _ := url.Parse(gw.URL)
	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(pu)}, Timeout: 10 * time.Second}
	call := func(prefix string) {
		t.Helper()
		resp, err := client.Get("http://" + host + prefix + "/x")
		if err != nil || resp.StatusCode != 200 {
			t.Fatalf("%s: %v %v", prefix, err, resp)
		}
		resp.Body.Close()
	}
	last := func() string { mu.Lock(); defer mu.Unlock(); return injected[len(injected)-1] }

	// /a inherits the Safe's one-minute cache: five requests, one read of the safe.
	for i := 0; i < 5; i++ {
		call("/a")
	}
	if valueReads.Load() != 1 {
		t.Fatalf("the Safe default should cache: %d value reads for 5 requests", valueReads.Load())
	}
	if last() != "pw-v1" {
		t.Fatalf("the credential must still be injected from the cache, got %q", last())
	}

	// /b has caching off: every request reads the safe, and it must not disturb /a's cache.
	for i := 0; i < 3; i++ {
		call("/b")
	}
	if valueReads.Load() != 4 {
		t.Fatalf("a connector with cache off must always read the safe: %d value reads", valueReads.Load())
	}
	call("/a")
	if valueReads.Load() != 4 {
		t.Fatal("/b's uncached reads must not evict or refresh /a's entry")
	}

	// /c has a 100ms TTL: once older than that it asks the safe whether the secret CHANGED,
	// and an unchanged answer costs a metadata request, not a read of the secret.
	time.Sleep(150 * time.Millisecond)
	call("/c")
	if valueReads.Load() != 4 || metaReads.Load() != 1 {
		t.Fatalf("an unchanged secret must be confirmed by metadata alone: value reads=%d metadata reads=%d", valueReads.Load(), metaReads.Load())
	}
	if last() != "pw-v1" {
		t.Fatalf("got %q", last())
	}

	// The secret changes in the safe: /c notices through the marker and picks up the new value.
	version.Store(2)
	time.Sleep(150 * time.Millisecond)
	call("/c")
	if metaReads.Load() != 2 || valueReads.Load() != 5 {
		t.Fatalf("a changed marker must trigger exactly one full read: value reads=%d metadata reads=%d", valueReads.Load(), metaReads.Load())
	}
	if last() != "pw-v2" {
		t.Fatalf("the new value must be injected after a change, got %q", last())
	}

	snap := st.Broker.Stats()
	if snap.Revalidated != 1 || len(snap.Entries) != 1 {
		t.Fatalf("stats should reflect one revalidation and one shared entry: %+v", snap)
	}
}
