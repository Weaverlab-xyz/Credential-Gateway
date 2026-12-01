package admin_test

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Weaverlab-xyz/Credential-Gateway/internal/admin"
	"github.com/Weaverlab-xyz/Credential-Gateway/internal/app"
	"github.com/Weaverlab-xyz/Credential-Gateway/internal/audit"
	_ "github.com/Weaverlab-xyz/Credential-Gateway/internal/provider/passwordsafe"
	_ "github.com/Weaverlab-xyz/Credential-Gateway/internal/provider/workloadcreds"
)

type env struct {
	srv    *httptest.Server
	client *http.Client
	cfg    string
	conns  string
	safe   *httptest.Server
	psAuth chan string
}

func setup(t *testing.T) *env {
	t.Setenv("GW_ADMIN_TOKEN", "letmein")
	t.Setenv("WLC_PAT", "pat-123")
	t.Setenv("PS_PAT", "ps-pat-456")
	t.Setenv("PS_KEY", "key")
	e := &env{psAuth: make(chan string, 4)}
	e.safe = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/Auth/SignAppin"):
			select {
			case e.psAuth <- r.Header.Get("Authorization"):
			default:
			}
			w.Write([]byte("{}"))
		case strings.HasSuffix(r.URL.Path, "/wlc/session"):
			if r.Header.Get("Authorization") != "Bearer pat-123" {
				w.WriteHeader(401)
				return
			}
			w.Write([]byte(`{"valid":true}`))
		case strings.Contains(r.URL.Path, "/wlc/static/tok"):
			w.Write([]byte(`{"secret":{"password":"hunter2"},"metadata":{"version":1}}`))
		default:
			w.WriteHeader(404)
		}
	}))
	t.Cleanup(e.safe.Close)

	dir := t.TempDir()
	e.conns = filepath.Join(dir, "connectors")
	os.Mkdir(e.conns, 0o700)
	e.cfg = filepath.Join(dir, "config.yaml")
	os.WriteFile(e.cfg, []byte("connectors_dir: "+filepath.ToSlash(e.conns)+"\nadmin:\n  listen: 127.0.0.1:0\n  insecure_http: true\n  token_env: GW_ADMIN_TOKEN\n"), 0o600)

	al, _ := audit.Open("")
	a := &app.App{Path: e.cfg, Audit: al}
	if err := a.Load(); err != nil {
		t.Fatal(err)
	}
	e.srv = httptest.NewServer((&admin.Server{App: a}).Routes())
	t.Cleanup(e.srv.Close)
	jar, _ := cookiejar.New(nil)
	e.client = &http.Client{Jar: jar}
	return e
}

func (e *env) do(method, path string, body any, hdr bool) (int, map[string]any) {
	var rdr io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rdr = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(method, e.srv.URL+path, rdr)
	if hdr {
		req.Header.Set("X-Requested-With", "ccgw")
	}
	resp, err := e.client.Do(req)
	if err != nil {
		panic(err)
	}
	defer resp.Body.Close()
	var m map[string]any
	json.NewDecoder(resp.Body).Decode(&m)
	return resp.StatusCode, m
}

func (e *env) login(t *testing.T) {
	if c, _ := e.do("POST", "/api/login", map[string]string{"token": "letmein"}, true); c != 200 {
		t.Fatalf("login %d", c)
	}
}

func TestAuthGuards(t *testing.T) {
	e := setup(t)
	if c, _ := e.do("GET", "/api/state", nil, false); c != 401 {
		t.Fatalf("unauthenticated state got %d", c)
	}
	if c, _ := e.do("POST", "/api/login", map[string]string{"token": "letmein"}, false); c != 400 {
		t.Fatalf("login without CSRF header got %d", c)
	}
	for i := 0; i < 5; i++ {
		if c, _ := e.do("POST", "/api/login", map[string]string{"token": "wrong"}, true); c != 401 {
			t.Fatalf("bad token got %d", c)
		}
	}
	if c, _ := e.do("POST", "/api/login", map[string]string{"token": "letmein"}, true); c != 429 {
		t.Fatalf("expected lockout, got %d", c)
	}
}

func TestMutationNeedsHeader(t *testing.T) {
	e := setup(t)
	e.login(t)
	if c, _ := e.do("PUT", "/api/config", map[string]any{}, false); c != 400 {
		t.Fatalf("PUT without header got %d", c)
	}
}

func TestRejectsInlineSecrets(t *testing.T) {
	e := setup(t)
	e.login(t)
	body := map[string]any{"providers": []map[string]any{{"name": "w", "type": "workloadcreds", "site_id": "s", "token": "literal-pat"}}}
	c, m := e.do("PUT", "/api/config", body, true)
	if c != 400 || !strings.Contains(m["error"].(string), "token_env") {
		t.Fatalf("inline secret accepted: %d %v", c, m)
	}
	c, _ = e.do("POST", "/api/test/provider", map[string]any{"type": "workloadcreds", "name": "w", "options": map[string]any{"site_id": "s", "token": "x"}}, true)
	if c != 400 {
		t.Fatalf("test endpoint accepted inline secret: %d", c)
	}
}

func TestEndToEndConfigAndHotReload(t *testing.T) {
	e := setup(t)
	e.login(t)
	opts := map[string]any{"site_id": "s1", "api_url": e.safe.URL + "/site", "token_env": "WLC_PAT"}

	c, m := e.do("POST", "/api/test/provider", map[string]any{"type": "workloadcreds", "name": "w", "options": opts}, true)
	if c != 200 || m["ok"] != true {
		t.Fatalf("test provider: %d %v", c, m)
	}
	opts["token_env"] = "NO_SUCH_VAR"
	_, m = e.do("POST", "/api/test/provider", map[string]any{"type": "workloadcreds", "name": "w", "options": opts}, true)
	if m["ok"] != false {
		t.Fatalf("missing env var should fail test: %v", m)
	}
	opts["token_env"] = "WLC_PAT"

	cfg := map[string]any{
		"providers": []map[string]any{{"name": "wlc", "type": "workloadcreds", "site_id": "s1", "api_url": e.safe.URL + "/site", "token_env": "WLC_PAT"}},
		"callers":   []map[string]any{{"name": "app", "cidrs": []string{"127.0.0.0/8"}}},
	}
	if c, m := e.do("PUT", "/api/config", cfg, true); c != 200 {
		t.Fatalf("put config: %d %v", c, m)
	}
	// Persisted without any secret value.
	b, _ := os.ReadFile(e.cfg)
	if strings.Contains(string(b), "pat-123") || !strings.Contains(string(b), "token_env: WLC_PAT") {
		t.Fatalf("config file wrong:\n%s", b)
	}

	// Hot reload: the new safe is usable immediately for a secret test.
	c, m = e.do("POST", "/api/test/ref", map[string]any{"provider": "wlc", "ref": map[string]string{"path": "prod/tok"}}, true)
	if c != 200 || m["ok"] != true || len(m["fields"].([]any)) != 1 {
		t.Fatalf("test ref: %d %v", c, m)
	}
	if raw, _ := json.Marshal(m); strings.Contains(string(raw), "hunter2") {
		t.Fatal("secret value leaked to the console")
	}

	// Connector save, then bad connector rolls back.
	conn := map[string]any{"match": map[string]any{"host": "api.example.com"}, "provider": "wlc",
		"ref": map[string]string{"path": "prod/tok"}, "inject": map[string]any{"type": "bearer"}, "callers": []string{"app"}}
	if c, m := e.do("PUT", "/api/connectors/good", conn, true); c != 200 {
		t.Fatalf("put connector: %d %v", c, m)
	}
	conn["callers"] = []string{"ghost"}
	if c, _ := e.do("PUT", "/api/connectors/bad", conn, true); c != 400 {
		t.Fatalf("bad connector accepted: %d", c)
	}
	if _, err := os.Stat(filepath.Join(e.conns, "bad.yaml")); err == nil {
		t.Fatal("bad connector file was left on disk")
	}
	if c, _ := e.do("PUT", "/api/connectors/Bad..Name", conn, true); c != 400 && c != 404 {
		t.Fatalf("invalid connector name accepted: %d", c)
	}
	if c, _ := e.do("DELETE", "/api/connectors/good", nil, true); c != 200 {
		t.Fatalf("delete connector: %d", c)
	}

	// Config that references a missing safe is rejected and the old config survives.
	bad := map[string]any{"providers": []any{}, "callers": cfg["callers"],
		"ccp_accounts": []map[string]any{{"safe": "S", "object": "O", "provider": "nope", "callers": []string{"app"}}}}
	if c, _ := e.do("PUT", "/api/config", bad, true); c != 400 {
		t.Fatalf("dangling provider accepted: %d", c)
	}
	_, st := e.do("GET", "/api/state", nil, false)
	if len(st["providers"].([]any)) != 1 {
		t.Fatal("previous config was lost after rejected save")
	}
}

func TestPasswordSafePATFactorSent(t *testing.T) {
	e := setup(t)
	e.login(t)
	opts := map[string]any{"base_url": e.safe.URL, "api_key_env": "PS_KEY", "runas": "svc", "pat_env": "PS_PAT"}
	c, m := e.do("POST", "/api/test/provider", map[string]any{"type": "passwordsafe", "name": "ps", "options": opts}, true)
	if c != 200 || m["ok"] != true {
		t.Fatalf("ps test: %d %v", c, m)
	}
	got := <-e.psAuth
	if got != "PS-Auth key=key; runas=svc; token=ps-pat-456;" {
		t.Fatalf("PS-Auth header = %q", got)
	}
}

func TestAuditEndpointsAndLogout(t *testing.T) {
	t.Setenv("GW_ADMIN_TOKEN", "letmein")
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.yaml")
	auditPath := filepath.Join(dir, "audit.jsonl")
	os.WriteFile(cfgPath, []byte("audit_file: "+filepath.ToSlash(auditPath)+"\nadmin:\n  listen: 127.0.0.1:0\n  insecure_http: true\n  token_env: GW_ADMIN_TOKEN\n"), 0o600)
	al, err := audit.Open(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	defer al.Close()
	a := &app.App{Path: cfgPath, Audit: al}
	if err := a.Load(); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer((&admin.Server{App: a}).Routes())
	defer srv.Close()
	jar, _ := cookiejar.New(nil)
	e := &env{srv: srv, client: &http.Client{Jar: jar}}

	e.login(t) // writes an audit event
	if c, m := e.do("POST", "/api/audit/verify", nil, true); c != 200 || m["ok"] != true {
		t.Fatalf("verify: %d %v", c, m)
	}
	req, _ := http.NewRequest("GET", srv.URL+"/api/audit", nil)
	resp, err := e.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	var events []map[string]any
	json.NewDecoder(resp.Body).Decode(&events)
	resp.Body.Close()
	if len(events) == 0 || events[0]["kind"] != "admin" {
		t.Fatalf("audit list: %v", events)
	}
	raw, _ := json.Marshal(events)
	if strings.Contains(string(raw), "letmein") {
		t.Fatal("admin token leaked into the audit log")
	}

	// Tampering is reported by verify.
	b, _ := os.ReadFile(auditPath)
	os.WriteFile(auditPath, []byte(strings.Replace(string(b), `"outcome":"ok"`, `"outcome":"no"`, 1)), 0o600)
	if _, m := e.do("POST", "/api/audit/verify", nil, true); m["ok"] != false {
		t.Fatalf("tampered log should fail verification: %v", m)
	}

	if c, _ := e.do("POST", "/api/logout", nil, true); c != 200 {
		t.Fatalf("logout %d", c)
	}
	if c, _ := e.do("GET", "/api/state", nil, false); c != 401 {
		t.Fatalf("session should be gone after logout, got %d", c)
	}
}

func TestIntegrationsCatalogEndpoint(t *testing.T) {
	e := setup(t)
	if c, _ := e.do("GET", "/api/integrations", nil, false); c != 401 {
		t.Fatalf("the catalog must require sign-in, got %d", c)
	}
	e.login(t)
	req, _ := http.NewRequest("GET", e.srv.URL+"/api/integrations", nil)
	resp, err := e.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var list []map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&list); err != nil || resp.StatusCode != 200 {
		t.Fatalf("status %d err %v", resp.StatusCode, err)
	}
	if len(list) < 20 {
		t.Fatalf("expected the full catalog, got %d entries", len(list))
	}
	var gh map[string]any
	for _, m := range list {
		if m["id"] == "github" {
			gh = m
		}
	}
	if gh == nil {
		t.Fatal("github entry missing")
	}
	conn, _ := gh["connector"].(map[string]any)
	match, _ := conn["match"].(map[string]any)
	inject, _ := conn["inject"].(map[string]any)
	if match["host"] != "api.github.com" || inject["type"] != "bearer" || gh["pattern"] != "proxy" {
		t.Fatalf("github entry shape wrong: %v", gh)
	}
}

func TestCacheStatsAndClear(t *testing.T) {
	e := setup(t)
	if c, _ := e.do("GET", "/api/cache", nil, false); c != 401 {
		t.Fatalf("cache stats must require sign-in, got %d", c)
	}
	e.login(t)
	cfg := map[string]any{
		"providers": []map[string]any{{"name": "wlc", "type": "workloadcreds", "site_id": "s1", "api_url": e.safe.URL + "/site", "token_env": "WLC_PAT", "cache_ttl": "1m", "cache_refresh_ahead": "10s"}},
		"callers":   []map[string]any{{"name": "app", "cidrs": []string{"127.0.0.0/8"}}},
	}
	if c, m := e.do("PUT", "/api/config", cfg, true); c != 200 {
		t.Fatalf("put config: %d %v", c, m)
	}
	// Two reads of the same secret through the Safe's default policy: one real read, one hit.
	for i := 0; i < 2; i++ {
		if c, m := e.do("POST", "/api/test/ref", map[string]any{"provider": "wlc", "ref": map[string]string{"path": "prod/tok"}}, true); c != 200 || m["ok"] != true {
			t.Fatalf("test ref: %d %v", c, m)
		}
	}
	req, _ := http.NewRequest("GET", e.srv.URL+"/api/cache", nil)
	resp, err := e.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	var raw strings.Builder
	var out map[string]any
	dec := json.NewDecoder(io.TeeReader(resp.Body, &raw))
	if err := dec.Decode(&out); err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if strings.Contains(raw.String(), "hunter2") {
		t.Fatalf("the cache listing leaked a secret value: %s", raw.String())
	}
	stats := out["stats"].(map[string]any)
	entries := stats["entries"].([]any)
	if len(entries) != 1 || stats["hits"].(float64) != 1 || stats["misses"].(float64) != 1 {
		t.Fatalf("expected one cached entry, one hit and one miss: %v", stats)
	}
	safes := out["safes"].([]any)
	if len(safes) != 1 {
		t.Fatalf("safes: %v", safes)
	}
	sp := safes[0].(map[string]any)
	if sp["ttl"] != "1m0s" || sp["refresh_ahead"] != "10s" || sp["conditional"] != true {
		t.Fatalf("effective policy of the Safe: %v", sp)
	}

	// Clear needs the CSRF header, rejects an unknown Safe, and reports what it dropped.
	if c, _ := e.do("POST", "/api/cache/clear", map[string]any{}, false); c != 400 {
		t.Fatalf("clear without the header got %d", c)
	}
	if c, _ := e.do("POST", "/api/cache/clear", map[string]any{"safe": "nope"}, true); c != 400 {
		t.Fatalf("clearing an unknown safe got %d", c)
	}
	if c, m := e.do("POST", "/api/cache/clear", map[string]any{"safe": "wlc"}, true); c != 200 || m["cleared"].(float64) != 1 {
		t.Fatalf("clear: %d %v", c, m)
	}
	req, _ = http.NewRequest("GET", e.srv.URL+"/api/cache", nil)
	resp, _ = e.client.Do(req)
	_ = json.NewDecoder(resp.Body).Decode(&out)
	resp.Body.Close()
	if n := len(out["stats"].(map[string]any)["entries"].([]any)); n != 0 {
		t.Fatalf("the cache should be empty after Clear, has %d", n)
	}
}
