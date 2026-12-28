package admin_test

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

const apiAudience = "ccgateway-api"

// authServer is a minimal OAuth issuer: discovery, a key set, and a way to mint access tokens.
type authServer struct {
	srv *httptest.Server
	key *rsa.PrivateKey
}

func newAuthServer(t *testing.T) *authServer {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	a := &authServer{key: key}
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer": a.srv.URL, "jwks_uri": a.srv.URL + "/keys",
			"authorization_endpoint": a.srv.URL + "/auth", "token_endpoint": a.srv.URL + "/tok",
			"id_token_signing_alg_values_supported": []string{"RS256"},
		})
	})
	mux.HandleFunc("/keys", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &key.PublicKey, KeyID: "k1", Algorithm: "RS256", Use: "sig"}}})
	})
	a.srv = httptest.NewServer(mux)
	t.Cleanup(a.srv.Close)
	return a
}

func (a *authServer) token(t *testing.T, claims map[string]any) string {
	t.Helper()
	sg, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: a.key}, (&jose.SignerOptions{}).WithType("JWT").WithHeader("kid", "k1"))
	if err != nil {
		t.Fatal(err)
	}
	base := map[string]any{"iss": a.srv.URL, "aud": apiAudience, "sub": "automation-1", "azp": "terraform",
		"exp": time.Now().Add(time.Hour).Unix(), "iat": time.Now().Unix(), "scope": "ccgateway.read"}
	for k, v := range claims {
		if v == nil {
			delete(base, k)
		} else {
			base[k] = v
		}
	}
	s, err := jwt.Signed(sg).Claims(base).Serialize()
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func apiEnv(t *testing.T) (*env, *authServer) {
	t.Helper()
	as := newAuthServer(t)
	return setupWith(t, "  api:\n    issuer: "+as.srv.URL+"\n    audience: "+apiAudience+"\n"), as
}

// call makes a request with a bearer token (none when tok is empty) and no console session.
func call(t *testing.T, e *env, method, path, tok string, body any) (int, http.Header, map[string]any) {
	t.Helper()
	var rdr io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rdr = strings.NewReader(string(b))
	}
	req, _ := http.NewRequest(method, e.srv.URL+path, rdr)
	if tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	resp, err := http.DefaultClient.Do(req) // a fresh client: no cookies
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var m map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&m)
	return resp.StatusCode, resp.Header, m
}

func TestAccessTokensAreVerifiedAndScopesDecideWhatTheyMayDo(t *testing.T) {
	e, as := apiEnv(t)

	// no credentials at all
	if code, h, _ := call(t, e, "GET", "/api/state", "", nil); code != 401 || !strings.HasPrefix(h.Get("WWW-Authenticate"), "Bearer") {
		t.Fatalf("no credentials: %d %v", code, h)
	}

	read := as.token(t, nil)
	if code, _, body := call(t, e, "GET", "/api/state", read, nil); code != 200 || body["me"] != "oauth:automation-1 (client terraform)" {
		t.Fatalf("a token with read may read, and is named in the response: %d %v", code, body)
	}
	// reading needs no anti-CSRF header: a bearer token is not sent by the browser on its own
	if code, _, _ := call(t, e, "POST", "/api/preview", read, map[string]any{"providers": []any{}, "callers": []any{}, "ccp_accounts": []any{}}); code != 200 {
		t.Fatalf("preview is a read: %d", code)
	}

	// write-class calls need the write scope
	cfg := map[string]any{"providers": []any{}, "ccp_accounts": []any{}, "callers": []any{map[string]any{"name": "agent", "cidrs": []string{"10.0.0.0/8"}}}}
	code, h, body := call(t, e, "PUT", "/api/config", read, cfg)
	if code != 403 || !strings.Contains(h.Get("WWW-Authenticate"), `error="insufficient_scope"`) || !strings.Contains(h.Get("WWW-Authenticate"), `scope="ccgateway.write"`) {
		t.Fatalf("read must not write: %d %v %v", code, h, body)
	}
	write := as.token(t, map[string]any{"scope": "openid ccgateway.write"})
	if code, _, body := call(t, e, "PUT", "/api/config", write, cfg); code != 200 {
		t.Fatalf("write may write: %d %v", code, body)
	}
	if code, _, _ := call(t, e, "GET", "/api/state", write, nil); code != 200 {
		t.Fatal("write also allows read")
	}

	// approving is its own power: write does not imply it
	if code, _, _ := call(t, e, "GET", "/api/approvals", write, nil); code != 200 {
		t.Fatal("listing approvals is a read")
	}
	if code, _, _ := call(t, e, "POST", "/api/approvals/abcdefabcdef/deny", write, nil); code != 403 {
		t.Fatalf("write must not approve or deny: %d", code)
	}
	approve := as.token(t, map[string]any{"scope": "ccgateway.approve"})
	if code, _, _ := call(t, e, "POST", "/api/approvals/abcdefabcdef/deny", approve, nil); code != 404 {
		t.Fatalf("approve may deny (nothing is waiting under that id, so 404): %d", code)
	}
	if code, _, _ := call(t, e, "PUT", "/api/config", approve, cfg); code != 403 {
		t.Fatal("approve must not change configuration")
	}

	// the scp claim, as a list or a string, counts too
	for _, scp := range []any{[]string{"ccgateway.write"}, "ccgateway.write"} {
		tk := as.token(t, map[string]any{"scope": nil, "scp": scp})
		if code, _, _ := call(t, e, "PUT", "/api/config", tk, cfg); code != 200 {
			t.Fatalf("scp %v: %d", scp, code)
		}
	}
}

func TestInvalidAccessTokensAreRefused(t *testing.T) {
	e, as := apiEnv(t)
	other, _ := rsa.GenerateKey(rand.Reader, 2048)
	forged := (&authServer{srv: as.srv, key: other}).token(t, map[string]any{"scope": "ccgateway.write"})
	for name, tok := range map[string]string{
		"wrong audience":  as.token(t, map[string]any{"aud": "another-api"}),
		"expired":         as.token(t, map[string]any{"exp": time.Now().Add(-time.Hour).Unix()}),
		"wrong issuer":    as.token(t, map[string]any{"iss": "https://elsewhere.example"}),
		"forged signer":   forged,
		"not a jwt":       "abcdefghijklmnop",
		"no scope at all": "", // placeholder, replaced below
	} {
		if tok == "" {
			tok = as.token(t, map[string]any{"scope": nil})
			if code, _, _ := call(t, e, "GET", "/api/state", tok, nil); code != 403 {
				t.Fatalf("%s: a valid token with no scopes is refused as lacking a scope: %d", name, code)
			}
			continue
		}
		code, h, _ := call(t, e, "GET", "/api/state", tok, nil)
		if code != 401 || !strings.Contains(h.Get("WWW-Authenticate"), `error="invalid_token"`) {
			t.Fatalf("%s: %d %v", name, code, h)
		}
	}
}

func TestBearerTokensAreRefusedWhenTheAPIIsNotConfigured(t *testing.T) {
	e := setup(t) // no admin.api
	as := newAuthServer(t)
	if code, _, body := call(t, e, "GET", "/api/state", as.token(t, nil), nil); code != 401 || !strings.Contains(body["error"].(string), "not configured") {
		t.Fatalf("%d %v", code, body)
	}
}

func TestReadOnlyModeStillRefusesChangesMadeWithAWriteToken(t *testing.T) {
	as := newAuthServer(t)
	e := setupWith(t, "  read_only: true\n  api:\n    issuer: "+as.srv.URL+"\n    audience: "+apiAudience+"\n")
	write := as.token(t, map[string]any{"scope": "ccgateway.write"})
	if code, _, _ := call(t, e, "PUT", "/api/config", write, map[string]any{"providers": []any{}, "callers": []any{}, "ccp_accounts": []any{}}); code != 403 {
		t.Fatalf("read-only means read-only, whatever the token: %d", code)
	}
	if code, _, _ := call(t, e, "GET", "/api/state", write, nil); code != 200 {
		t.Fatal("reads still work")
	}
}

func TestSwaggerUIAndTheSpecArePublic(t *testing.T) {
	e := setup(t)
	for path, want := range map[string]string{
		"/apidocs/":                     "swagger-ui-bundle.js",
		"/apidocs/init.js":              "/api/openapi.json",
		"/apidocs/swagger-ui-bundle.js": "SwaggerUIBundle",
		"/apidocs/swagger-ui.css":       ".swagger-ui",
		"/apidocs/oauth2-redirect.html": "oauth2-redirect.js",
		"/apidocs/LICENSE":              "Apache License",
		"/api/openapi.json":             `"openapi"`,
	} {
		resp, err := http.Get(e.srv.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != 200 || !strings.Contains(string(b), want) {
			t.Fatalf("%s: %d, missing %q", path, resp.StatusCode, want)
		}
		if strings.HasPrefix(path, "/apidocs/") && !strings.Contains(resp.Header.Get("Content-Security-Policy"), "img-src 'self' data:") {
			t.Fatalf("%s: the docs page needs data: images for Swagger UI's icons: %q", path, resp.Header.Get("Content-Security-Policy"))
		}
	}
	// /api/docs sends people to the UI
	c := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := c.Get(e.srv.URL + "/api/docs")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusFound || resp.Header.Get("Location") != "/apidocs/" {
		t.Fatalf("/api/docs: %d %q", resp.StatusCode, resp.Header.Get("Location"))
	}
}

// ---------- the OpenAPI document must describe exactly the endpoints that exist ----------

func getSpec(t *testing.T, e *env) map[string]any {
	t.Helper()
	resp, err := http.Get(e.srv.URL + "/api/openapi.json")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var doc map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&doc); err != nil {
		t.Fatal(err)
	}
	return doc
}

func oauthScopes(op map[string]any) []string {
	var out []string
	for _, req := range op["security"].([]any) {
		if sc, ok := req.(map[string]any)["oauth2"].([]any); ok {
			for _, s := range sc {
				out = append(out, s.(string))
			}
		}
	}
	return out
}

func collectRefs(v any, out *[]string) {
	switch x := v.(type) {
	case map[string]any:
		for k, e := range x {
			if r, ok := e.(string); ok && k == "$ref" {
				*out = append(*out, r)
			} else {
				collectRefs(e, out)
			}
		}
	case []any:
		for _, e := range x {
			collectRefs(e, out)
		}
	}
}

func TestOpenAPIDescribesExactlyTheEndpointsThatExist(t *testing.T) {
	e, _ := apiEnv(t)
	doc := getSpec(t, e)
	if doc["openapi"] != "3.0.3" {
		t.Fatalf("openapi: %v", doc["openapi"])
	}
	paths := doc["paths"].(map[string]any)
	methods := []string{"get", "put", "post", "delete"}

	have := map[string]string{} // "METHOD /path" -> scope
	for _, r := range e.admin.APIRoutes() {
		have[r.Pattern] = r.Scope
		parts := strings.SplitN(r.Pattern, " ", 2)
		item, ok := paths[parts[1]].(map[string]any)
		if !ok {
			t.Fatalf("%s is a real endpoint but the document has no path %s", r.Pattern, parts[1])
		}
		op, ok := item[strings.ToLower(parts[0])].(map[string]any)
		if !ok {
			t.Fatalf("%s is a real endpoint but the document has no such operation", r.Pattern)
		}
		want := map[string]string{"read": "ccgateway.read", "write": "ccgateway.write", "approve": "ccgateway.approve"}[r.Scope]
		if got := oauthScopes(op); len(got) != 1 || got[0] != want {
			t.Fatalf("%s needs the %s scope but the document says %v", r.Pattern, want, got)
		}
	}
	ids := map[string]bool{}
	for path, raw := range paths {
		item := raw.(map[string]any)
		for _, m := range methods {
			op, ok := item[m].(map[string]any)
			if !ok {
				continue
			}
			id, _ := op["operationId"].(string)
			if id == "" || ids[id] {
				t.Fatalf("%s %s needs a unique operationId (got %q)", m, path, id)
			}
			ids[id] = true
			if resp, _ := op["responses"].(map[string]any); resp == nil || resp["200"] == nil {
				t.Fatalf("%s %s documents no 200 response", m, path)
			}
			if strings.HasPrefix(path, "/AIMWebService/") {
				continue // the CCP endpoint is another listener
			}
			if _, real := have[strings.ToUpper(m)+" "+path]; !real {
				t.Fatalf("the document describes %s %s but the gateway has no such endpoint", strings.ToUpper(m), path)
			}
		}
	}
	// every $ref resolves
	var refs []string
	collectRefs(doc, &refs)
	for _, r := range refs {
		parts := strings.Split(strings.TrimPrefix(r, "#/"), "/")
		var cur any = doc
		for _, p := range parts {
			m, ok := cur.(map[string]any)
			if !ok || m[p] == nil {
				t.Fatalf("$ref %s does not resolve (stopped at %s)", r, p)
			}
			cur = m[p]
		}
	}
	// the OAuth flows come from the issuer's discovery document
	flows := doc["components"].(map[string]any)["securitySchemes"].(map[string]any)["oauth2"].(map[string]any)["flows"].(map[string]any)
	code := flows["authorizationCode"].(map[string]any)
	if !strings.HasSuffix(code["authorizationUrl"].(string), "/auth") || !strings.HasSuffix(code["tokenUrl"].(string), "/tok") {
		t.Fatalf("the Authorize dialog should use the issuer's own endpoints: %v", code)
	}
	if flows["clientCredentials"].(map[string]any)["scopes"].(map[string]any)["ccgateway.approve"] == nil {
		t.Fatal("scopes should be described")
	}
}

func TestOpenAPIWithoutOAuthOffersOnlyTheConsoleSession(t *testing.T) {
	doc := getSpec(t, setup(t))
	schemes := doc["components"].(map[string]any)["securitySchemes"].(map[string]any)
	if schemes["oauth2"] != nil {
		t.Fatal("without admin.api the document must not advertise OAuth")
	}
	for path, raw := range doc["paths"].(map[string]any) {
		for _, m := range []string{"get", "put", "post", "delete"} {
			if op, ok := raw.(map[string]any)[m].(map[string]any); ok && !strings.HasPrefix(path, "/AIMWebService/") && len(oauthScopes(op)) != 0 {
				t.Fatalf("%s %s still lists an oauth2 requirement", m, path)
			}
		}
	}
}

func TestOpenAPIUsesTheConfiguredScopeNames(t *testing.T) {
	as := newAuthServer(t)
	e := setupWith(t, "  api:\n    issuer: "+as.srv.URL+"\n    audience: "+apiAudience+"\n    scope_read: gw:r\n    scope_write: gw:w\n    scope_approve: gw:a\n    authorization_url: https://login.example.com/authorize\n    token_url: https://login.example.com/token\n    swagger_client_id: swagger-ui\n")
	doc := getSpec(t, e)
	got := oauthScopes(doc["paths"].(map[string]any)["/api/approvals/{id}/approve"].(map[string]any)["post"].(map[string]any))
	if len(got) != 1 || got[0] != "gw:a" {
		t.Fatalf("scope names: %v", got)
	}
	flow := doc["components"].(map[string]any)["securitySchemes"].(map[string]any)["oauth2"].(map[string]any)["flows"].(map[string]any)["authorizationCode"].(map[string]any)
	if flow["authorizationUrl"] != "https://login.example.com/authorize" || doc["x-swagger-client-id"] != "swagger-ui" {
		t.Fatalf("configured endpoints and client id should be used: %v %v", flow, doc["x-swagger-client-id"])
	}
	// and the tokens are checked against those names
	if code, _, _ := call(t, e, "GET", "/api/state", as.token(t, map[string]any{"scope": "ccgateway.read"}), nil); code != 403 {
		t.Fatalf("the default scope name no longer works once renamed: %d", code)
	}
	if code, _, _ := call(t, e, "GET", "/api/state", as.token(t, map[string]any{"scope": "gw:r"}), nil); code != 200 {
		t.Fatalf("the configured scope name works: %d", code)
	}
}

// Swagger UI's Authorize dialog POSTs to the OAuth token endpoint from the browser, so the docs page's
// content policy must allow that origin, and only that one.
func TestDocsPageAllowsOnlyTheTokenEndpointOrigin(t *testing.T) {
	e := setupWith(t, "  api:\n    issuer: https://idp.example.com\n    audience: gw\n    authorization_url: https://login.example.com/authorize\n    token_url: https://login.example.com/oauth/token\n    swagger_client_id: swagger-ui\n")
	resp, err := http.Get(e.srv.URL + "/apidocs/")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	csp := resp.Header.Get("Content-Security-Policy")
	if !strings.Contains(csp, "connect-src 'self' https://login.example.com;") {
		t.Fatalf("the token endpoint's origin should be allowed to connect: %q", csp)
	}
	if strings.Contains(csp, "idp.example.com") || strings.Contains(csp, "*") {
		t.Fatalf("nothing else should be allowed: %q", csp)
	}
	// the console itself keeps the strict policy
	resp, err = http.Get(e.srv.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if strings.Contains(resp.Header.Get("Content-Security-Policy"), "login.example.com") {
		t.Fatal("the console's policy must not allow the identity provider")
	}
}

func TestDocsPageStaysSelfOnlyWithoutTheAPI(t *testing.T) {
	e := setup(t)
	resp, err := http.Get(e.srv.URL + "/apidocs/")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if !strings.Contains(resp.Header.Get("Content-Security-Policy"), "connect-src 'self';") {
		t.Fatalf("%q", resp.Header.Get("Content-Security-Policy"))
	}
}

func TestThemeEndpoint(t *testing.T) {
	e := setupWith(t, "  theme:\n    preset: beyondtrust\n    product_name: Acme Gateway\n    accent: \"#00AA55\"\n")
	// Public: the sign-in page needs it before anyone has signed in.
	code, m := e.do("GET", "/api/theme", nil, false)
	if code != 200 || m["preset"] != "beyondtrust" || m["product_name"] != "Acme Gateway" {
		t.Fatalf("theme: %d %v", code, m)
	}
	light, _ := m["light"].(map[string]any)
	if light["primary"] != "#1903a6" || light["header"] != "#030973" || light["accent"] != "#00aa55" {
		t.Fatalf("light colors: %v", light)
	}
	e.login(t)
	if _, st := e.do("GET", "/api/state", nil, false); st["theme_warnings"] != nil {
		t.Fatalf("no warnings expected: %v", st["theme_warnings"])
	}
}

func TestThemeDefaultIsEmpty(t *testing.T) {
	e := setup(t)
	_, m := e.do("GET", "/api/theme", nil, false)
	if m["preset"] != "default" || m["product_name"] != nil {
		t.Fatalf("%v", m)
	}
	if l, _ := m["light"].(map[string]any); len(l) != 0 {
		t.Fatalf("default must not override colors: %v", l)
	}
}
