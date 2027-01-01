package e2e

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"

	"github.com/Weaverlab-xyz/Credential-Gateway/internal/audit"
	"github.com/Weaverlab-xyz/Credential-Gateway/internal/broker"
	"github.com/Weaverlab-xyz/Credential-Gateway/internal/config"
	"github.com/Weaverlab-xyz/Credential-Gateway/internal/connector"
	"github.com/Weaverlab-xyz/Credential-Gateway/internal/metrics"
	"github.com/Weaverlab-xyz/Credential-Gateway/internal/provider"
	"github.com/Weaverlab-xyz/Credential-Gateway/internal/proxy"
)

type oauthRig struct {
	gw   *httptest.Server
	key  *rsa.PrivateKey
	iss  string
	seen chan string
	cfg  *config.Config
}

func (o *oauthRig) token(t *testing.T, sub string) string {
	t.Helper()
	return o.tokenWith(t, sub, nil)
}

func (o *oauthRig) tokenWith(t *testing.T, sub string, extra map[string]any) string {
	t.Helper()
	sg, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: o.key}, (&jose.SignerOptions{}).WithType("JWT").WithHeader("kid", "k1"))
	if err != nil {
		t.Fatal(err)
	}
	claims := map[string]any{"iss": o.iss, "aud": "gateway-mcp", "sub": sub, "exp": time.Now().Add(time.Hour).Unix(), "iat": time.Now().Unix()}
	for k, v := range extra {
		claims[k] = v
	}
	s, err := jwt.Signed(sg).Claims(claims).Serialize()
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func setupOAuth(t *testing.T) *oauthRig {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	o := &oauthRig{key: key, seen: make(chan string, 8)}
	mux := http.NewServeMux()
	idp := httptest.NewServer(mux)
	t.Cleanup(idp.Close)
	o.iss = idp.URL
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"issuer": idp.URL, "jwks_uri": idp.URL + "/keys", "id_token_signing_alg_values_supported": []string{"RS256"}})
	})
	mux.HandleFunc("/keys", func(w http.ResponseWriter, _ *http.Request) {
		b, _ := json.Marshal(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &key.PublicKey, KeyID: "k1", Algorithm: "RS256", Use: "sig"}}})
		_, _ = w.Write(b)
	})

	safe := mockSafe()
	t.Cleanup(safe.Close)
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		o.seen <- r.Header.Get("Authorization")
		_, _ = io.WriteString(w, "pong")
	}))
	t.Cleanup(up.Close)
	host := strings.TrimPrefix(up.URL, "http://")
	dir := t.TempDir()
	base := func(pfx string) string {
		return "match: {host: " + host + ", path_prefix: " + pfx + "}\nprovider: wlc\nref: {path: prod/token}\ninject: {type: bearer}\nupstream_scheme: http\nallow_plaintext: true\nallow_internal_upstream: true\n"
	}
	_ = os.WriteFile(filepath.Join(dir, "open.yaml"), []byte("name: open\n"+base("/mcp/a")+"callers: [alice]\nreverse: {enabled: true, path: /signin, upstream_path: /mcp/a, oauth: true}\n"), 0o600)
	_ = os.WriteFile(filepath.Join(dir, "quiet.yaml"), []byte("name: quiet\n"+base("/mcp/b")+"callers: [alice]\nreverse: {enabled: true, path: /quiet, upstream_path: /mcp/b}\n"), 0o600)
	_ = os.WriteFile(filepath.Join(dir, "other.yaml"), []byte("name: other\n"+base("/mcp/c")+"callers: [bob]\nreverse: {enabled: true, path: /bobs, upstream_path: /mcp/c, oauth: true}\n"), 0o600)

	cfg := &config.Config{
		Callers: []config.Caller{
			{Name: "alice", JWT: &config.JWTMatch{Issuer: idp.URL, Audience: "gateway-mcp", Subject: []string{"alice@example.com"}}},
			{Name: "bob", JWT: &config.JWTMatch{Issuer: idp.URL, Audience: "gateway-mcp", Subject: []string{"bob@example.com"}}},
		},
		Providers: []config.ProviderConfig{{Name: "wlc", Type: "workloadcreds"}},
	}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	// The issuer here is plain http, which the configuration refuses to advertise: set it after validation.
	cfg.Reverse.OAuth = &config.ReverseOAuth{PublicURL: "https://gateway.example.com", AuthorizationServers: []string{idp.URL}, Scopes: []string{"mcp.access"}}
	o.cfg = cfg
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
	h := &proxy.Handler{Cfg: cfg, Connectors: conns, Broker: br, Audit: al}
	o.gw = httptest.NewServer(http.HandlerFunc(h.ServeReverse))
	t.Cleanup(o.gw.Close)
	return o
}

func (o *oauthRig) do(t *testing.T, method, path, token string, hdr map[string]string) (int, http.Header, string) {
	t.Helper()
	req, _ := http.NewRequest(method, o.gw.URL+path, nil)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, resp.Header, string(b)
}

func TestOAuthChallengeTellsAnMCPClientWhereToSignIn(t *testing.T) {
	o := setupOAuth(t)
	status, hdr, _ := o.do(t, "POST", "/signin/x", "", nil)
	want := `Bearer resource_metadata="https://gateway.example.com/.well-known/oauth-protected-resource/signin"`
	if status != 401 || hdr.Get("WWW-Authenticate") != want {
		t.Fatalf("no token: %d %q", status, hdr.Get("WWW-Authenticate"))
	}
	status, hdr, _ = o.do(t, "POST", "/signin/x", "not-a-valid-token-0123456789", nil)
	if status != 401 || hdr.Get("WWW-Authenticate") != want+`, error="invalid_token"` {
		t.Fatalf("bad token: %d %q", status, hdr.Get("WWW-Authenticate"))
	}
	// The same refusal as before for a connector that did not opt in, and for unknown paths.
	var first string
	for name, path := range map[string]string{"not opted in": "/quiet/x", "unknown": "/nothing/x"} {
		s, h, b := o.do(t, "POST", path, "", nil)
		if s != 403 || h.Get("WWW-Authenticate") != "" {
			t.Fatalf("%s: %d %v", name, s, h)
		}
		if first == "" {
			first = b
		} else if b != first {
			t.Fatalf("%s: a different body would tell a stranger what exists", name)
		}
	}
}

func TestOAuthSignedInCallerGetsTheSafesToken(t *testing.T) {
	o := setupOAuth(t)
	if s, _, _ := o.do(t, "POST", "/signin/x", o.token(t, "alice@example.com"), nil); s != 200 {
		t.Fatalf("a signed-in caller: %d", s)
	}
	if got := <-o.seen; got != "Bearer wlc-key" {
		t.Fatalf("the upstream must see the Safe's token and not the client's: %q", got)
	}
	// Signed in but not allowed on this connector: signing in again would not help, so no challenge.
	s, h, _ := o.do(t, "POST", "/signin/x", o.token(t, "bob@example.com"), nil)
	if s != 403 || h.Get("WWW-Authenticate") != "" {
		t.Fatalf("a caller that is not permitted: %d %v", s, h)
	}
}

func TestOAuthResourceMetadata(t *testing.T) {
	o := setupOAuth(t)
	s, h, body := o.do(t, "GET", "/.well-known/oauth-protected-resource/signin", "", map[string]string{"X-Forwarded-Host": "evil.example"})
	if s != 200 || !strings.HasPrefix(h.Get("Content-Type"), "application/json") {
		t.Fatalf("%d %v", s, h)
	}
	var doc struct {
		Resource string   `json:"resource"`
		Servers  []string `json:"authorization_servers"`
		Scopes   []string `json:"scopes_supported"`
		Methods  []string `json:"bearer_methods_supported"`
	}
	if err := json.Unmarshal([]byte(body), &doc); err != nil {
		t.Fatal(err)
	}
	if doc.Resource != "https://gateway.example.com/signin" || len(doc.Servers) != 1 || doc.Servers[0] != o.iss || len(doc.Scopes) != 1 || doc.Methods[0] != "header" {
		t.Fatalf("%+v", doc)
	}
	var first string
	for name, path := range map[string]string{
		"not opted in":       "/.well-known/oauth-protected-resource/quiet",
		"unknown":            "/.well-known/oauth-protected-resource/nothing",
		"no path":            "/.well-known/oauth-protected-resource",
		"deeper than path":   "/.well-known/oauth-protected-resource/signin/x",
		"another well-known": "/.well-known/openid-configuration",
	} {
		s, _, b := o.do(t, "GET", path, "", nil)
		if s != 403 {
			t.Fatalf("%s: %d", name, s)
		}
		if first == "" {
			first = b
		} else if b != first {
			t.Fatalf("%s: a different body", name)
		}
	}
}

func TestOAuthPublicHostsAdvertiseOnlyListedHosts(t *testing.T) {
	o := setupOAuth(t)
	host := strings.TrimPrefix(o.gw.URL, "http://")
	o.cfg.Reverse.OAuth = &config.ReverseOAuth{PublicHosts: []string{host}, AuthorizationServers: []string{o.iss}}
	s, h, _ := o.do(t, "POST", "/signin/x", "", nil)
	if want := `Bearer resource_metadata="https://` + host + `/.well-known/oauth-protected-resource/signin"`; s != 401 || h.Get("WWW-Authenticate") != want {
		t.Fatalf("a listed host: %d %q", s, h.Get("WWW-Authenticate"))
	}
	if s, _, body := o.do(t, "GET", "/.well-known/oauth-protected-resource/signin", "", nil); s != 200 || !strings.Contains(body, `"resource":"https://`+host+`/signin"`) {
		t.Fatalf("metadata for a listed host: %d %s", s, body)
	}
	// A host that is not listed gets the plain refusal: nothing is advertised, and a forged Host cannot steer clients.
	req, _ := http.NewRequest("POST", o.gw.URL+"/signin/x", nil)
	req.Host = "evil.example"
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 403 || resp.Header.Get("WWW-Authenticate") != "" {
		t.Fatalf("an unlisted host: %d %v", resp.StatusCode, resp.Header)
	}
	req, _ = http.NewRequest("GET", o.gw.URL+"/.well-known/oauth-protected-resource/signin", nil)
	req.Host = "evil.example"
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 403 {
		t.Fatalf("metadata for an unlisted host: %d", resp.StatusCode)
	}
}

func TestOAuthAGroupClaimDecidesWhoMayUseAConnector(t *testing.T) {
	o := setupOAuth(t)
	o.cfg.Callers[0].JWT = &config.JWTMatch{Issuer: o.iss, Audience: "gateway-mcp", Claims: map[string]config.ClaimValues{"groups": {"g-mcp", "g-admins"}, "scp": {"mcp.access"}}}
	in := map[string]any{"groups": []string{"g-other", "g-mcp"}, "scp": "mcp.access offline_access"}
	if s, _, _ := o.do(t, "POST", "/signin/x", o.tokenWith(t, "someone", in), nil); s != 200 {
		t.Fatalf("a member of an allowed group with the scope: %d", s)
	}
	<-o.seen
	for name, extra := range map[string]map[string]any{
		"not in a group":   {"groups": []string{"g-other"}, "scp": "mcp.access"},
		"scope is missing": {"groups": []string{"g-mcp"}, "scp": "offline_access"},
		"no groups claim":  {"scp": "mcp.access"},
	} {
		// A token that does not satisfy any caller's rules identifies nobody, so the client is told to sign in again.
		if s, h, _ := o.do(t, "POST", "/signin/x", o.tokenWith(t, "someone", extra), nil); s != 401 || !strings.Contains(h.Get("WWW-Authenticate"), `error="invalid_token"`) {
			t.Fatalf("%s: %d %q", name, s, h.Get("WWW-Authenticate"))
		}
	}
}

func TestOAuthCountsChallengesAndMetadata(t *testing.T) {
	o := setupOAuth(t)
	chal := func(reason string) int64 {
		return metrics.Default.Value("ccgateway_oauth_challenges_total", "connector", "open", "reason", reason)
	}
	meta := func() int64 { return metrics.Default.Value("ccgateway_oauth_metadata_total", "connector", "open") }
	n0, i0, m0 := chal("no_token"), chal("invalid_token"), meta()
	o.do(t, "POST", "/signin/x", "", nil)
	o.do(t, "POST", "/signin/x", "not-a-valid-token-0123456789", nil)
	o.do(t, "GET", "/.well-known/oauth-protected-resource/signin", "", nil)
	o.do(t, "GET", "/.well-known/oauth-protected-resource/quiet", "", nil) // not opted in: not counted
	if chal("no_token") != n0+1 || chal("invalid_token") != i0+1 || meta() != m0+1 {
		t.Fatalf("counts: no_token %d, invalid_token %d, metadata %d", chal("no_token")-n0, chal("invalid_token")-i0, meta()-m0)
	}
}
