package e2e

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Weaverlab-xyz/Credential-Gateway/internal/audit"
	"github.com/Weaverlab-xyz/Credential-Gateway/internal/broker"
	"github.com/Weaverlab-xyz/Credential-Gateway/internal/ccp"
	"github.com/Weaverlab-xyz/Credential-Gateway/internal/config"
	"github.com/Weaverlab-xyz/Credential-Gateway/internal/connector"
	"github.com/Weaverlab-xyz/Credential-Gateway/internal/provider"
	_ "github.com/Weaverlab-xyz/Credential-Gateway/internal/provider/passwordsafe"
	_ "github.com/Weaverlab-xyz/Credential-Gateway/internal/provider/secretssafe"
	_ "github.com/Weaverlab-xyz/Credential-Gateway/internal/provider/workloadcreds"
	"github.com/Weaverlab-xyz/Credential-Gateway/internal/proxy"
)

// mockSafe speaks enough of Password Safe, Secrets Safe and Workload Credentials.
func mockSafe() *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		const b = "/BeyondTrust/api/public/v3"
		switch r.URL.Path {
		case b + "/Auth/SignAppin":
			w.Write([]byte("{}"))
		case b + "/ManagedAccounts":
			json.NewEncoder(w).Encode(map[string]any{"SystemId": 1, "AccountId": 7, "AccountName": "svc-db", "SystemName": "db01"})
		case b + "/Requests":
			w.Write([]byte(`"9"`))
		case b + "/Credentials/9":
			w.Write([]byte(`"ps-pass"`))
		case b + "/Requests/9/Checkin":
			w.WriteHeader(204)
		case b + "/Secrets-Safe/Secrets":
			json.NewEncoder(w).Encode([]map[string]any{{"Id": "s1", "Title": "api", "FolderPath": "Apps"}})
		case b + "/Secrets-Safe/Secrets/s1":
			json.NewEncoder(w).Encode(map[string]any{"Id": "s1", "Username": "ss-user", "Password": "ss-pass"})
		case "/site/site1/wlc/static/token":
			if r.Header.Get("Authorization") != "Bearer pat" {
				w.WriteHeader(401)
				return
			}
			json.NewEncoder(w).Encode(map[string]any{"secret": map[string]any{"password": "wlc-key"}, "metadata": map[string]any{"version": 1}})
		default:
			w.WriteHeader(404)
		}
	}))
}

type rig struct {
	ccp   *httptest.Server
	proxy *httptest.Server
	log   string
	seen  chan http.Header
	host  string

	cfg *config.Config
	br  *broker.Broker
	al  *audit.Logger
}

func setup(t *testing.T) *rig {
	v := mockSafe()
	t.Cleanup(v.Close)
	rg := &rig{seen: make(chan http.Header, 8), log: filepath.Join(t.TempDir(), "audit.jsonl")}
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rg.seen <- r.Header.Clone()
		w.Write([]byte("hello " + r.URL.RawQuery))
	}))
	t.Cleanup(up.Close)

	dir := t.TempDir()
	host := strings.TrimPrefix(up.URL, "http://")
	rg.host = host
	write := func(n, s string) { os.WriteFile(filepath.Join(dir, n), []byte(s), 0o600) }
	write("basic.yaml", "name: basic\nmatch: {host: "+host+", path_prefix: /basic}\nprovider: ps\nref: {system: db01, account: svc-db}\ninject: {type: basic}\nupstream_scheme: http\nallow_plaintext: true\nallow_internal_upstream: true\ncallers: [app]\n")
	write("key.yaml", "name: key\nmatch: {host: "+host+", path_prefix: /key}\nprovider: wlc\nref: {path: prod/token}\ninject: {type: header, header: X-Api-Key}\nupstream_scheme: http\nallow_plaintext: true\nallow_internal_upstream: true\ncallers: [app]\n")
	write("qs.yaml", "name: qs\nmatch: {host: "+host+", path_prefix: /qs}\nprovider: ss\nref: {title: api, path: Apps}\ninject: {type: query, param: k}\nupstream_scheme: http\nallow_plaintext: true\nallow_internal_upstream: true\ncallers: [app]\n")
	write("other.yaml", "name: other\nmatch: {host: "+host+", path_prefix: /other}\nprovider: ps\nref: {system: db01, account: svc-db}\ninject: {type: bearer}\nupstream_scheme: http\nallow_plaintext: true\nallow_internal_upstream: true\ncallers: [nobody-else]\n")

	cfg := &config.Config{
		Callers: []config.Caller{{Name: "app", CIDRs: []string{"127.0.0.0/8"}}, {Name: "billing-app", CIDRs: []string{"127.0.0.0/8"}, AppID: "billing"}, {Name: "nobody-else", CIDRs: []string{"10.9.9.0/24"}}},
		Accounts: []config.CCPAccount{
			{Safe: "Prod", Object: "db", Provider: "wlc", Ref: map[string]string{"path": "prod/token"}, Callers: []string{"billing-app"}},
		},
		Providers: []config.ProviderConfig{{Name: "ps", Type: "passwordsafe"}, {Name: "ss", Type: "secretssafe"}, {Name: "wlc", Type: "workloadcreds"}},
	}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	// Validate() builds CIDR nets; re-run is idempotent only once, so don't call twice.
	br := broker.New()
	mk := func(typ, name string, o map[string]any) {
		p, err := provider.New(typ, name, o)
		if err != nil {
			t.Fatal(err)
		}
		br.Add(p, broker.Policy{})
	}
	mk("passwordsafe", "ps", map[string]any{"base_url": v.URL, "api_key": "k", "runas": "gw"})
	mk("secretssafe", "ss", map[string]any{"base_url": v.URL, "api_key": "k", "runas": "gw"})
	mk("workloadcreds", "wlc", map[string]any{"site_id": "site1", "api_url": v.URL + "/site", "token": "pat"})
	conns, err := connector.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	al, _ := audit.Open(rg.log)
	t.Cleanup(func() { al.Close() })

	rg.cfg, rg.br, rg.al = cfg, br, al
	rg.ccp = httptest.NewServer((&ccp.Handler{Cfg: cfg, Broker: br, Audit: al}).Routes())
	rg.proxy = httptest.NewServer(&proxy.Handler{Cfg: cfg, Connectors: conns, Broker: br, Audit: al})
	t.Cleanup(rg.ccp.Close)
	t.Cleanup(rg.proxy.Close)
	return rg
}

func (r *rig) next(t *testing.T) http.Header {
	select {
	case h := <-r.seen:
		return h
	case <-time.After(3 * time.Second):
		t.Fatal("upstream never received a request")
		return nil
	}
}

func viaProxy(t *testing.T, rg *rig, target string) (int, string) {
	pu, _ := url.Parse(rg.proxy.URL)
	c := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(pu)}}
	req, _ := http.NewRequest("GET", target, nil)
	req.Header.Set("Authorization", "Bearer client-smuggled")
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

func TestProxyInjectsFromAllSafes(t *testing.T) {
	rg := setup(t)
	check := func(path string, verify func(h http.Header)) {
		code, body := viaProxy(t, rg, "http://"+rg.host+path)
		if code != 200 {
			t.Fatalf("%s: status %d body %q", path, code, body)
		}
		h := rg.next(t)
		if strings.Contains(h.Get("Authorization"), "smuggled") {
			t.Fatalf("%s: client-supplied credential leaked upstream", path)
		}
		verify(h)
	}
	check("/basic/x", func(h http.Header) {
		u, p, _ := (&http.Request{Header: h}).BasicAuth()
		if u != "svc-db" || p != "ps-pass" {
			t.Fatalf("password safe basic auth wrong: %q %q", u, p)
		}
	})
	check("/key/x", func(h http.Header) {
		if h.Get("X-Api-Key") != "wlc-key" || h.Get("Authorization") != "" {
			t.Fatalf("workload creds header wrong: %v", h)
		}
	})
	code, body := viaProxy(t, rg, "http://"+rg.host+"/qs/x?a=1")
	if code != 200 || !strings.Contains(body, "k=ss-pass") || !strings.Contains(body, "a=1") {
		t.Fatalf("secrets safe query inject: %d %q", code, body)
	}
	rg.next(t)
}

func TestProxyDeniesUnknownAndUnauthorized(t *testing.T) {
	rg := setup(t)
	if code, _ := viaProxy(t, rg, "http://"+rg.host+"/other/x"); code != 403 {
		t.Fatalf("unauthorized caller got %d", code)
	}
	if code, _ := viaProxy(t, rg, "http://"+rg.host+"/nomatch"); code != 403 {
		t.Fatalf("no connector got %d", code)
	}
	if code, _ := viaProxy(t, rg, "http://unknown.example/"); code != 403 {
		t.Fatalf("unknown host got %d", code)
	}
}

func TestCCPEndpoint(t *testing.T) {
	rg := setup(t)
	get := func(q string) (int, map[string]any) {
		resp, err := http.Get(rg.ccp.URL + "/AIMWebService/api/Accounts?" + q)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var m map[string]any
		json.NewDecoder(resp.Body).Decode(&m)
		return resp.StatusCode, m
	}
	code, m := get("AppID=billing&Safe=Prod&Object=db")
	if code != 200 || m["Content"] != "wlc-key" || m["Safe"] != "Prod" || m["Folder"] != "Root" {
		t.Fatalf("ccp: %d %v", code, m)
	}
	if code, _ := get("AppID=wrong&Safe=Prod&Object=db"); code != 403 {
		t.Fatalf("wrong AppID got %d", code)
	}
	if code, _ := get("AppID=billing&Safe=Prod&Object=missing"); code != 403 {
		t.Fatalf("unknown object got %d", code)
	}
}

func TestAuditChainAndNoSecrets(t *testing.T) {
	rg := setup(t)
	viaProxy(t, rg, "http://"+rg.host+"/basic/x")
	rg.next(t)
	viaProxy(t, rg, "http://"+rg.host+"/other/x")
	if resp, err := http.Get(rg.ccp.URL + "/AIMWebService/api/Accounts?AppID=billing&Safe=Prod&Object=db"); err == nil {
		resp.Body.Close()
	}
	n, err := audit.Verify(rg.log)
	if err != nil || n < 3 {
		t.Fatalf("verify n=%d err=%v", n, err)
	}
	b, _ := os.ReadFile(rg.log)
	for _, secret := range []string{"ps-pass", "wlc-key", "ss-pass", "smuggled"} {
		if strings.Contains(string(b), secret) {
			t.Fatalf("audit log leaked %q", secret)
		}
	}
	// tamper detection
	os.WriteFile(rg.log, []byte(strings.Replace(string(b), `"outcome":"ok"`, `"outcome":"xx"`, 1)), 0o600)
	if _, err := audit.Verify(rg.log); err == nil {
		t.Fatal("tampering not detected")
	}
}
