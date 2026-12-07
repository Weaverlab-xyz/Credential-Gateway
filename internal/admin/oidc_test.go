package admin_test

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"

	"github.com/Weaverlab-xyz/Credential-Gateway/internal/admin"
	"github.com/Weaverlab-xyz/Credential-Gateway/internal/app"
	"github.com/Weaverlab-xyz/Credential-Gateway/internal/audit"
)

// ---------- mock identity provider ----------

type codeInfo struct {
	challenge, method, nonce string
}

type idp struct {
	srv   *httptest.Server
	key   *rsa.PrivateKey
	other *rsa.PrivateKey // for "signed by the wrong key"
	kid   string

	mu       sync.Mutex
	codes    map[string]codeInfo
	claims   map[string]any // extra claims merged into the ID token
	mutate   func(map[string]any)
	badSig   bool
	sawS256  bool
	sawVerif bool
	redirect string
	clientID string
}

func newIDP(t *testing.T, clientID, redirect string) *idp {
	t.Helper()
	k1, _ := rsa.GenerateKey(rand.Reader, 2048)
	k2, _ := rsa.GenerateKey(rand.Reader, 2048)
	p := &idp{key: k1, other: k2, kid: "k1", codes: map[string]codeInfo{}, claims: map[string]any{}, clientID: clientID, redirect: redirect}
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{
			"issuer": p.srv.URL, "authorization_endpoint": p.srv.URL + "/authorize", "token_endpoint": p.srv.URL + "/token",
			"jwks_uri": p.srv.URL + "/jwks", "id_token_signing_alg_values_supported": []string{"RS256"},
		})
	})
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &p.key.PublicKey, KeyID: p.kid, Algorithm: "RS256", Use: "sig"}}})
	})
	mux.HandleFunc("/authorize", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if q.Get("client_id") != p.clientID || q.Get("redirect_uri") != p.redirect || q.Get("response_type") != "code" || q.Get("state") == "" {
			http.Error(w, "bad authorize request", 400)
			return
		}
		code := "code-" + q.Get("state")[:8]
		p.mu.Lock()
		p.codes[code] = codeInfo{challenge: q.Get("code_challenge"), method: q.Get("code_challenge_method"), nonce: q.Get("nonce")}
		if q.Get("code_challenge_method") == "S256" {
			p.sawS256 = true
		}
		p.mu.Unlock()
		u, _ := url.Parse(p.redirect)
		v := u.Query()
		v.Set("code", code)
		v.Set("state", q.Get("state"))
		u.RawQuery = v.Encode()
		http.Redirect(w, r, u.String(), http.StatusFound)
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		p.mu.Lock()
		ci, ok := p.codes[r.Form.Get("code")]
		delete(p.codes, r.Form.Get("code")) // authorization codes are single use
		p.sawVerif = p.sawVerif || r.Form.Get("code_verifier") != ""
		claims, mutate, badSig := p.claims, p.mutate, p.badSig
		p.mu.Unlock()
		sum := sha256.Sum256([]byte(r.Form.Get("code_verifier")))
		if !ok || ci.method != "S256" || base64.RawURLEncoding.EncodeToString(sum[:]) != ci.challenge {
			w.WriteHeader(400)
			json.NewEncoder(w).Encode(map[string]string{"error": "invalid_grant"})
			return
		}
		c := map[string]any{"iss": p.srv.URL, "sub": "user-1", "aud": p.clientID, "iat": time.Now().Unix(),
			"exp": time.Now().Add(5 * time.Minute).Unix(), "nonce": ci.nonce}
		for k, v := range claims {
			c[k] = v
		}
		if mutate != nil {
			mutate(c)
		}
		key := p.key
		if badSig {
			key = p.other
		}
		sig, _ := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: jose.JSONWebKey{Key: key, KeyID: p.kid}}, (&jose.SignerOptions{}).WithType("JWT"))
		raw, _ := jwt.Signed(sig).Claims(c).Serialize()
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{"access_token": "at", "token_type": "Bearer", "expires_in": 300, "id_token": raw})
	})
	p.srv = httptest.NewServer(mux)
	t.Cleanup(p.srv.Close)
	return p
}

// ---------- gateway under test ----------

type ssoEnv struct {
	gw    *httptest.Server
	idp   *idp
	audit string
	jar   http.CookieJar
}

// setupSSO starts the admin console with SSO configured. oidcYAML is the body of
// the admin.oidc block (indented 4 spaces) after issuer/client/redirect lines.
func setupSSO(t *testing.T, rules string) *ssoEnv { return setupSSOWith(t, rules, "") }

// setupSSOWith is setupSSO with more settings under admin: (indented 2 spaces).
func setupSSOWith(t *testing.T, rules, adminExtra string) *ssoEnv {
	t.Helper()
	t.Setenv("GW_ADMIN_TOKEN", "letmein")
	gw := httptest.NewUnstartedServer(nil)
	redirect := "http://" + gw.Listener.Addr().String() + "/auth/callback"
	p := newIDP(t, "gw-client", redirect)

	dir := t.TempDir()
	auditPath := filepath.Join(dir, "audit.jsonl")
	cfgPath := filepath.Join(dir, "config.yaml")
	y := "audit_file: " + filepath.ToSlash(auditPath) + "\nadmin:\n  listen: 127.0.0.1:0\n  insecure_http: true\n  token_env: GW_ADMIN_TOKEN\n  oidc:\n" +
		"    issuer: " + p.srv.URL + "\n    client_id: gw-client\n    redirect_url: " + redirect + "\n" + rules + adminExtra
	if err := os.WriteFile(cfgPath, []byte(y), 0o600); err != nil {
		t.Fatal(err)
	}
	al, err := audit.Open(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { al.Close() })
	a := &app.App{Path: cfgPath, Audit: al}
	if err := a.Load(); err != nil {
		t.Fatal(err)
	}
	gw.Config.Handler = (&admin.Server{App: a}).Routes()
	gw.Start()
	t.Cleanup(gw.Close)
	jar, _ := cookiejar.New(nil)
	return &ssoEnv{gw: gw, idp: p, audit: auditPath, jar: jar}
}

const groupRule = "    group_claim: groups\n    admin_group: gw-admins\n"

func (e *ssoEnv) client(jar http.CookieJar, follow bool) *http.Client {
	c := &http.Client{Jar: jar, Timeout: 10 * time.Second}
	if !follow {
		c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	}
	return c
}

// signIn runs the whole browser flow and returns the final URL and whether the session works.
func (e *ssoEnv) signIn(t *testing.T) (final *url.URL, signedIn bool) {
	t.Helper()
	c := e.client(e.jar, true)
	resp, err := c.Get(e.gw.URL + "/auth/login")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	r2, err := c.Get(e.gw.URL + "/api/state")
	if err != nil {
		t.Fatal(err)
	}
	r2.Body.Close()
	if r2.StatusCode != 200 {
		if b, err := os.ReadFile(e.audit); err == nil {
			t.Logf("audit trail after failed sign-in:\n%s", b)
		}
	}
	return resp.Request.URL, r2.StatusCode == 200
}

// steps performs the flow manually and returns the callback URL the IdP redirects to.
func (e *ssoEnv) steps(t *testing.T, jar http.CookieJar) (callback string) {
	t.Helper()
	c := e.client(jar, false)
	r1, err := c.Get(e.gw.URL + "/auth/login")
	if err != nil || r1.StatusCode != 302 {
		t.Fatalf("login step: %v %v", err, r1)
	}
	r1.Body.Close()
	r2, err := c.Get(r1.Header.Get("Location")) // IdP /authorize
	if err != nil || r2.StatusCode != 302 {
		t.Fatalf("authorize step: %v %v", err, r2)
	}
	r2.Body.Close()
	return r2.Header.Get("Location")
}

func status(t *testing.T, c *http.Client, u string) int {
	t.Helper()
	resp, err := c.Get(u)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	return resp.StatusCode
}

// ---------- tests ----------

func TestSSOHappyPathUsesPKCEAndAuditsIdentity(t *testing.T) {
	e := setupSSO(t, groupRule)
	e.idp.claims = map[string]any{"email": "ann@example.com", "email_verified": true, "groups": []string{"staff", "gw-admins"}}
	final, ok := e.signIn(t)
	if !ok || final.Path != "/" || final.RawQuery != "" {
		t.Fatalf("expected a signed-in session at /, got %v signedIn=%v", final, ok)
	}
	if !e.idp.sawS256 || !e.idp.sawVerif {
		t.Fatalf("PKCE not used: S256=%v verifier=%v", e.idp.sawS256, e.idp.sawVerif)
	}
	// The console knows who signed in, and the audit trail records the person.
	resp, _ := e.client(e.jar, true).Get(e.gw.URL + "/api/state")
	var st map[string]any
	json.NewDecoder(resp.Body).Decode(&st)
	resp.Body.Close()
	if st["me"] != "ann@example.com" {
		t.Fatalf("me = %v", st["me"])
	}
	b, _ := os.ReadFile(e.audit)
	if !strings.Contains(string(b), "sso login") || !strings.Contains(string(b), "ann@example.com") {
		t.Fatalf("audit missing SSO login:\n%s", b)
	}
	if _, err := audit.Verify(e.audit); err != nil {
		t.Fatal(err)
	}
}

func TestSSOSessionCookieIsStrictAndHTTPOnly(t *testing.T) {
	e := setupSSO(t, groupRule)
	e.idp.claims = map[string]any{"groups": []string{"gw-admins"}}
	if _, ok := e.signIn(t); !ok {
		t.Fatal("sign-in failed")
	}
	u, _ := url.Parse(e.gw.URL)
	found := false
	for _, c := range e.jar.Cookies(u) {
		if c.Name == "ccgw_session" {
			found = true
		}
	}
	if !found {
		t.Fatal("no session cookie")
	}
	// Inspect attributes from a raw callback response.
	jar2, _ := cookiejar.New(nil)
	cb := e.steps(t, jar2)
	resp, _ := e.client(jar2, false).Get(cb)
	resp.Body.Close()
	var sess *http.Cookie
	for _, c := range resp.Cookies() {
		if c.Name == "ccgw_session" {
			sess = c
		}
	}
	if sess == nil || !sess.HttpOnly || sess.SameSite != http.SameSiteStrictMode {
		t.Fatalf("session cookie not HttpOnly+Strict: %+v", sess)
	}
}

func TestSSOStartCookieIsLaxAndHTTPOnly(t *testing.T) {
	e := setupSSO(t, groupRule)
	resp, _ := e.client(e.jar, false).Get(e.gw.URL + "/auth/login")
	resp.Body.Close()
	var c *http.Cookie
	for _, k := range resp.Cookies() {
		if k.Name == "ccgw_oidc" {
			c = k
		}
	}
	if c == nil || !c.HttpOnly || c.SameSite != http.SameSiteLaxMode || c.Path != "/auth" {
		t.Fatalf("state cookie wrong: %+v", c)
	}
	loc, _ := url.Parse(resp.Header.Get("Location"))
	q := loc.Query()
	if q.Get("code_challenge_method") != "S256" || q.Get("code_challenge") == "" || q.Get("nonce") == "" || q.Get("state") == "" {
		t.Fatalf("authorize URL missing PKCE/nonce/state: %v", q)
	}
	if strings.Contains(loc.String(), "client_secret") {
		t.Fatal("a client secret must never be sent")
	}
}

func TestSSODefaultDeny(t *testing.T) {
	e := setupSSO(t, groupRule)
	e.idp.claims = map[string]any{"email": "bob@example.com", "email_verified": true, "groups": []string{"staff"}}
	final, ok := e.signIn(t)
	if ok || final.Query().Get("error") != "denied" {
		t.Fatalf("non-admin got in: %v signedIn=%v", final, ok)
	}
	b, _ := os.ReadFile(e.audit)
	if !strings.Contains(string(b), "not an authorized admin") || !strings.Contains(string(b), "bob@example.com") {
		t.Fatalf("denial not audited:\n%s", b)
	}
}

func TestSSOAuthorizationRules(t *testing.T) {
	cases := []struct {
		name   string
		rules  string
		claims map[string]any
		allow  bool
	}{
		{"group as string", groupRule, map[string]any{"groups": "gw-admins"}, true},
		{"group as array", groupRule, map[string]any{"groups": []string{"x", "gw-admins"}}, true},
		{"wrong group", groupRule, map[string]any{"groups": []string{"gw-admin"}}, false},
		{"no group claim", groupRule, map[string]any{}, false},
		{"subject allowlist", "    allowed_subjects: [user-1]\n", map[string]any{}, true},
		{"other subject", "    allowed_subjects: [user-2]\n", map[string]any{}, false},
		{"verified email, case-insensitive", "    allowed_emails: [Ann@Example.com]\n", map[string]any{"email": "ann@example.COM", "email_verified": true}, true},
		{"unverified email rejected", "    allowed_emails: [ann@example.com]\n", map[string]any{"email": "ann@example.com", "email_verified": false}, false},
		{"missing email_verified rejected", "    allowed_emails: [ann@example.com]\n", map[string]any{"email": "ann@example.com"}, false},
		{"unverified allowed when opted in", "    allowed_emails: [ann@example.com]\n    allow_unverified_email: true\n", map[string]any{"email": "ann@example.com"}, true},
		{"other email", "    allowed_emails: [ann@example.com]\n", map[string]any{"email": "eve@example.com", "email_verified": true}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := setupSSO(t, tc.rules)
			e.idp.claims = tc.claims
			if _, ok := e.signIn(t); ok != tc.allow {
				t.Fatalf("allow=%v, got signedIn=%v", tc.allow, ok)
			}
		})
	}
}

func TestSSOCallbackAttacks(t *testing.T) {
	e := setupSSO(t, groupRule)
	e.idp.claims = map[string]any{"groups": []string{"gw-admins"}}

	// 1. A forged callback with no matching cookie (stale or attacker-crafted).
	fresh, _ := cookiejar.New(nil)
	if c := status(t, e.client(fresh, false), e.gw.URL+"/auth/callback?code=x&state=y"); c != 400 {
		t.Fatalf("forged callback got %d", c)
	}

	// 2. Login CSRF: the victim's browser opens a callback the ATTACKER started.
	attackerJar, _ := cookiejar.New(nil)
	attackerCallback := e.steps(t, attackerJar) // attacker holds the code+state, victim lacks the cookie
	victim, _ := cookiejar.New(nil)
	if c := status(t, e.client(victim, false), attackerCallback); c != 400 {
		t.Fatalf("login CSRF got %d", c)
	}
	if status(t, e.client(victim, true), e.gw.URL+"/api/state") != 401 {
		t.Fatal("victim browser must not become signed in")
	}

	// 3. Right cookie, wrong state value.
	j3, _ := cookiejar.New(nil)
	cb := e.steps(t, j3)
	u, _ := url.Parse(cb)
	q := u.Query()
	q.Set("state", "tampered")
	u.RawQuery = q.Encode()
	if c := status(t, e.client(j3, false), u.String()); c != 400 {
		t.Fatalf("tampered state got %d", c)
	}

	// 4. Replay: a callback works once, never twice.
	j4, _ := cookiejar.New(nil)
	cb4 := e.steps(t, j4)
	c4 := e.client(j4, false)
	if c := status(t, c4, cb4); c != 302 {
		t.Fatalf("first use should redirect, got %d", c)
	}
	if c := status(t, c4, cb4); c != 400 {
		t.Fatalf("replayed callback got %d", c)
	}
	// Even if the attacker re-sets the cookie, the server-side state is gone.
	su, _ := url.Parse(cb4)
	req, _ := http.NewRequest("GET", cb4, nil)
	req.AddCookie(&http.Cookie{Name: "ccgw_oidc", Value: su.Query().Get("state")})
	resp, _ := (&http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}).Do(req)
	resp.Body.Close()
	if resp.StatusCode != 400 {
		t.Fatalf("replay with forged cookie got %d", resp.StatusCode)
	}
}

func TestSSORejectsBadIDTokens(t *testing.T) {
	type tc struct {
		setup  func(e *ssoEnv)
		reason string // must appear in the audit trail, so the rejection is for the right cause
	}
	cases := map[string]tc{
		"wrong audience": {func(e *ssoEnv) { e.idp.mutate = func(c map[string]any) { c["aud"] = "someone-else" } }, "id_token verification failed"},
		"wrong issuer":   {func(e *ssoEnv) { e.idp.mutate = func(c map[string]any) { c["iss"] = "https://evil.example" } }, "id_token verification failed"},
		"expired": {func(e *ssoEnv) {
			e.idp.mutate = func(c map[string]any) { c["exp"] = time.Now().Add(-time.Hour).Unix() }
		}, "id_token verification failed"},
		"bad signature":  {func(e *ssoEnv) { e.idp.badSig = true }, "id_token verification failed"},
		"nonce mismatch": {func(e *ssoEnv) { e.idp.mutate = func(c map[string]any) { c["nonce"] = "replayed-from-another-login" } }, "nonce mismatch"},
		"missing nonce":  {func(e *ssoEnv) { e.idp.mutate = func(c map[string]any) { delete(c, "nonce") } }, "nonce mismatch"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			e := setupSSO(t, groupRule)
			e.idp.claims = map[string]any{"groups": []string{"gw-admins"}} // would be authorized if the token were valid
			c.setup(e)
			final, ok := e.signIn(t)
			if ok || final.Query().Get("error") != "failed" {
				t.Fatalf("invalid ID token accepted: %v signedIn=%v", final, ok)
			}
			if b, _ := os.ReadFile(e.audit); !strings.Contains(string(b), c.reason) {
				t.Fatalf("rejected for the wrong reason, want %q in audit:\n%s", c.reason, b)
			}
		})
	}
}

func TestSSOIdPErrorIsNotReflected(t *testing.T) {
	e := setupSSO(t, groupRule)
	c := e.client(e.jar, false)
	r1, _ := c.Get(e.gw.URL + "/auth/login") // establishes the cookie
	r1.Body.Close()
	resp, err := c.Get(e.gw.URL + "/auth/callback?error=access_denied&error_description=%3Cscript%3Ealert(1)%3C/script%3E")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	loc := resp.Header.Get("Location")
	if resp.StatusCode != 302 || loc != "/?error=cancelled" {
		t.Fatalf("got %d %q", resp.StatusCode, loc)
	}
}

func TestSSOIdPDownDoesNotBreakGatewayOrTokenLogin(t *testing.T) {
	e := setupSSO(t, groupRule)
	e.idp.srv.Close() // identity provider outage
	if c := status(t, e.client(e.jar, false), e.gw.URL+"/auth/login"); c != 502 {
		t.Fatalf("expected 502 while the IdP is down, got %d", c)
	}
	// Break-glass token login still works.
	body := strings.NewReader(`{"token":"letmein"}`)
	req, _ := http.NewRequest("POST", e.gw.URL+"/api/login", body)
	req.Header.Set("X-Requested-With", "ccgw")
	resp, err := e.client(e.jar, true).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("token login failed: %d", resp.StatusCode)
	}
}

func TestLoginOptionsAndSSOOff(t *testing.T) {
	e := setupSSO(t, groupRule)
	resp, _ := e.client(e.jar, true).Get(e.gw.URL + "/api/login-options")
	var o map[string]bool
	json.NewDecoder(resp.Body).Decode(&o)
	resp.Body.Close()
	if !o["sso"] || !o["token"] {
		t.Fatalf("options: %v", o)
	}
	// Without SSO configured the SSO endpoints do not exist.
	plain := setup(t)
	for _, p := range []string{"/auth/login", "/auth/callback"} {
		r, _ := http.Get(plain.srv.URL + p)
		r.Body.Close()
		if r.StatusCode != 404 {
			t.Fatalf("%s without SSO should 404, got %d", p, r.StatusCode)
		}
	}
	r, _ := http.Get(plain.srv.URL + "/api/login-options")
	var o2 map[string]bool
	json.NewDecoder(r.Body).Decode(&o2)
	r.Body.Close()
	if o2["sso"] || !o2["token"] {
		t.Fatalf("plain options: %v", o2)
	}
}

// One address must not be able to fill the table of unfinished sign-ins and so lock everyone else out.
func TestSSOOneAddressCannotUseUpEverySignInSlot(t *testing.T) {
	e := setupSSO(t, groupRule)
	c := e.client(e.jar, false)
	refused := 0
	for i := 0; i < 40; i++ {
		resp, err := c.Get(e.gw.URL + "/auth/login")
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode == http.StatusTooManyRequests {
			refused++
		}
	}
	if refused == 0 {
		t.Fatal("40 unfinished sign-ins from one address must be refused after the first 20")
	}
}
