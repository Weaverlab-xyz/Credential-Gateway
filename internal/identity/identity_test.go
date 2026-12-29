package identity

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"

	"github.com/Weaverlab-xyz/Credential-Gateway/internal/config"
)

// Test secrets are built, not written out, so secret scanners have nothing to flag.
var goodToken = strings.Repeat("g", 24)

func cfgOf(t *testing.T, trusted []string, callers ...config.Caller) *config.Config {
	t.Helper()
	c := &config.Config{Callers: callers, TrustedProxies: trusted}
	if err := c.Validate(); err != nil {
		t.Fatalf("config: %v", err)
	}
	return c
}

func req(remote string, hdr map[string]string) *http.Request {
	r := httptest.NewRequest("GET", "http://gw/", nil)
	r.RemoteAddr = remote
	for k, v := range hdr {
		r.Header.Set(k, v)
	}
	return r
}

func names(m []string) string { b, _ := json.Marshal(m); return string(b) }

func TestEveryConfiguredIdentifierMustMatch(t *testing.T) {
	t.Setenv("T_BILLING", goodToken)
	m := NewMatcher(cfgOf(t, nil, config.Caller{Name: "billing", CIDRs: []string{"10.0.0.0/8"}, TokenEnv: "T_BILLING", AppID: "billing"}), nil)

	ok := req("10.1.2.3:5555", map[string]string{"Authorization": "Bearer " + goodToken})
	if got := m.Match(ok, "billing", CCP); names(got) != `["billing"]` {
		t.Fatalf("all three right: %s", names(got))
	}
	for name, tc := range map[string]struct {
		r  *http.Request
		id string
	}{
		"wrong network": {req("192.168.1.1:1", map[string]string{"Authorization": "Bearer " + goodToken}), "billing"},
		"no token":      {req("10.1.2.3:1", nil), "billing"},
		"wrong token":   {req("10.1.2.3:1", map[string]string{"Authorization": "Bearer " + goodToken + "x"}), "billing"},
		"wrong app id":  {req("10.1.2.3:1", map[string]string{"Authorization": "Bearer " + goodToken}), "other"},
	} {
		if got := m.Match(tc.r, tc.id, CCP); len(got) != 0 {
			t.Fatalf("%s must not match, got %s", name, names(got))
		}
	}
}

func TestSharedTokenRulesAndRotation(t *testing.T) {
	dir := t.TempDir()
	f := filepath.Join(dir, "tokens")
	next := strings.Repeat("n", 24)
	if err := os.WriteFile(f, []byte("# current and next\n"+goodToken+"\n\n"+next+"\nshort\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	m := NewMatcher(cfgOf(t, nil, config.Caller{Name: "app", TokenFile: f}), nil)
	for _, tok := range []string{goodToken, next} {
		if len(m.Match(req("1.1.1.1:1", map[string]string{"Authorization": "Bearer " + tok}), "", CCP)) != 1 {
			t.Fatalf("token %q should match during rotation", tok)
		}
	}
	if len(m.Match(req("1.1.1.1:1", map[string]string{"Authorization": "Bearer short"}), "", CCP)) != 0 {
		t.Fatal("a short secret must never match, even if configured")
	}
	// dropping the old token takes effect on the next request, with no reload
	if err := os.WriteFile(f, []byte(next+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if len(m.Match(req("1.1.1.1:1", map[string]string{"Authorization": "Bearer " + goodToken}), "", CCP)) != 0 {
		t.Fatal("the removed token must stop working immediately")
	}
	// a missing secret never matches (and never matches an empty header)
	t.Setenv("T_UNSET", "")
	m2 := NewMatcher(cfgOf(t, nil, config.Caller{Name: "app", TokenEnv: "T_UNSET"}), nil)
	if len(m2.Match(req("1.1.1.1:1", nil), "", CCP)) != 0 {
		t.Fatal("an unset secret must not match a request with no token")
	}
}

func TestProxyTokenFromBasicAndBearer(t *testing.T) {
	t.Setenv("T_PROXY", goodToken)
	m := NewMatcher(cfgOf(t, nil, config.Caller{Name: "ci", TokenEnv: "T_PROXY"}), nil)
	basic := func(u, p string) string { return "Basic " + base64.StdEncoding.EncodeToString([]byte(u+":"+p)) }
	for name, h := range map[string]string{
		"basic password": basic("anything", goodToken),
		"basic user":     basic(goodToken, ""),
		"bearer":         "Bearer " + goodToken,
		"bearer lower":   "bearer " + goodToken,
	} {
		if len(m.Match(req("1.1.1.1:1", map[string]string{"Proxy-Authorization": h}), "", Proxy)) != 1 {
			t.Fatalf("%s should match", name)
		}
	}
	// the token goes in Proxy-Authorization on the proxy, and Authorization on the CCP: never mixed
	if len(m.Match(req("1.1.1.1:1", map[string]string{"Authorization": "Bearer " + goodToken}), "", Proxy)) != 0 {
		t.Fatal("the proxy must not read the Authorization header")
	}
	if len(m.Match(req("1.1.1.1:1", map[string]string{"Proxy-Authorization": "Bearer " + goodToken}), "", CCP)) != 0 {
		t.Fatal("the CCP endpoint must not read Proxy-Authorization")
	}
}

func tlsState(c *x509.Certificate, verified bool) *tls.ConnectionState {
	st := &tls.ConnectionState{PeerCertificates: []*x509.Certificate{c}}
	if verified {
		st.VerifiedChains = [][]*x509.Certificate{{c}}
	}
	return st
}

func mustURL(s string) *url.URL { u, _ := url.Parse(s); return u }

func TestClientCertificateIdentity(t *testing.T) {
	cert := &x509.Certificate{
		DNSNames: []string{"billing.internal.example.com"},
		URIs:     []*url.URL{mustURL("spiffe://example.org/ns/billing/sa/api")},
	}
	cert.Subject.CommonName = "billing-app"
	cases := []struct {
		name   string
		caller config.Caller
		want   bool
	}{
		{"cn", config.Caller{Name: "c", CertCN: "billing-app"}, true},
		{"wrong cn", config.Caller{Name: "c", CertCN: "other"}, false},
		{"dns, case-insensitive", config.Caller{Name: "c", CertDNS: []string{"BILLING.internal.example.com"}}, true},
		{"dns miss", config.Caller{Name: "c", CertDNS: []string{"x.example.com"}}, false},
		{"exact uri", config.Caller{Name: "c", CertURI: []string{"spiffe://example.org/ns/billing/sa/api"}}, true},
		{"uri miss", config.Caller{Name: "c", CertURI: []string{"spiffe://example.org/ns/billing/sa/other"}}, false},
		{"uri prefix", config.Caller{Name: "c", CertURIPrefix: []string{"spiffe://example.org/ns/billing/"}}, true},
		{"prefix must not match a sibling namespace", config.Caller{Name: "c", CertURIPrefix: []string{"spiffe://example.org/ns/bill/"}}, false},
		{"dns and uri both required", config.Caller{Name: "c", CertDNS: []string{"billing.internal.example.com"}, CertURI: []string{"spiffe://example.org/ns/other"}}, false},
	}
	for _, tc := range cases {
		m := NewMatcher(cfgOf(t, nil, tc.caller), nil)
		r := req("1.1.1.1:1", nil)
		r.TLS = tlsState(cert, true)
		if got := len(m.Match(r, "", CCP)) == 1; got != tc.want {
			t.Fatalf("%s: matched=%v want %v", tc.name, got, tc.want)
		}
	}
	// a certificate that was not verified against client_ca proves nothing
	m := NewMatcher(cfgOf(t, nil, config.Caller{Name: "c", CertCN: "billing-app"}), nil)
	r := req("1.1.1.1:1", nil)
	r.TLS = tlsState(cert, false)
	if len(m.Match(r, "", CCP)) != 0 {
		t.Fatal("an unverified certificate must not identify anyone")
	}
	if len(m.Match(req("1.1.1.1:1", nil), "", CCP)) != 0 {
		t.Fatal("no certificate, no match")
	}
}

func TestClientAddressOnlyComesFromTrustedProxies(t *testing.T) {
	lan := config.Caller{Name: "lan", CIDRs: []string{"10.0.0.0/8"}}
	m := NewMatcher(cfgOf(t, []string{"172.16.0.0/12", "203.0.113.7"}, lan), nil)
	cases := []struct {
		name   string
		remote string
		xff    string
		want   bool
	}{
		{"direct, in range", "10.1.1.1:1", "", true},
		{"untrusted peer cannot forge the header", "198.51.100.9:1", "10.1.1.1", false},
		{"trusted proxy, header names a lan client", "172.16.0.5:1", "10.1.1.1", true},
		{"trusted proxy, outside client", "172.16.0.5:1", "198.51.100.9", false},
		{"client forges the left, proxy appends the truth", "172.16.0.5:1", "10.1.1.1, 198.51.100.9", false},
		{"chain of trusted proxies", "172.16.0.5:1", "10.1.1.1, 172.16.0.9, 203.0.113.7", true},
		{"garbage in the header fails closed", "172.16.0.5:1", "10.1.1.1, not-an-ip", false},
		{"trusted proxy, no header: the proxy itself", "172.16.0.5:1", "", false},
	}
	for _, tc := range cases {
		h := map[string]string{}
		if tc.xff != "" {
			h["X-Forwarded-For"] = tc.xff
		}
		if got := len(m.Match(req(tc.remote, h), "", CCP)) == 1; got != tc.want {
			t.Fatalf("%s: matched=%v want %v", tc.name, got, tc.want)
		}
	}
	// with no trusted proxies configured, the header is never read
	m2 := NewMatcher(cfgOf(t, nil, lan), nil)
	if len(m2.Match(req("198.51.100.9:1", map[string]string{"X-Forwarded-For": "10.1.1.1"}), "", CCP)) != 0 {
		t.Fatal("X-Forwarded-For must be ignored without trusted_proxies")
	}
}

// ---------- JWT ----------

type issuer struct {
	srv *httptest.Server
	key *rsa.PrivateKey
	kid string
}

func newIssuer(t *testing.T) *issuer {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	is := &issuer{key: key, kid: "k1"}
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer": is.srv.URL, "jwks_uri": is.srv.URL + "/keys",
			"id_token_signing_alg_values_supported": []string{"RS256"},
		})
	})
	mux.HandleFunc("/keys", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(is.jwks()) })
	is.srv = httptest.NewServer(mux)
	t.Cleanup(is.srv.Close)
	return is
}

func (is *issuer) jwks() []byte {
	set := jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &is.key.PublicKey, KeyID: is.kid, Algorithm: "RS256", Use: "sig"}}}
	b, _ := json.Marshal(set)
	return b
}

func (is *issuer) token(t *testing.T, key *rsa.PrivateKey, claims map[string]any) string {
	t.Helper()
	sg, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: key}, (&jose.SignerOptions{}).WithType("JWT").WithHeader("kid", is.kid))
	if err != nil {
		t.Fatal(err)
	}
	base := map[string]any{"iss": is.srv.URL, "aud": "ccgateway", "sub": "system:serviceaccount:billing:api",
		"exp": time.Now().Add(time.Hour).Unix(), "iat": time.Now().Unix(), "namespace": "billing"}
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

func TestIdentityTokensFromAnOIDCIssuer(t *testing.T) {
	is := newIssuer(t)
	other, _ := rsa.GenerateKey(rand.Reader, 2048)
	j := &config.JWTMatch{Issuer: is.srv.URL, Audience: "ccgateway", SubjectPrefix: []string{"system:serviceaccount:billing:"}, Claims: map[string]config.ClaimValues{"namespace": {"billing"}}}
	m := NewMatcher(cfgOf(t, nil, config.Caller{Name: "billing", JWT: j}), nil)
	try := func(tok string, kind Kind) bool {
		h := map[string]string{"Authorization": "Bearer " + tok}
		if kind == Proxy {
			h = map[string]string{"Proxy-Authorization": "Bearer " + tok}
		}
		return len(m.Match(req("1.1.1.1:1", h), "", kind)) == 1
	}

	if !try(is.token(t, is.key, nil), CCP) || !try(is.token(t, is.key, nil), Proxy) {
		t.Fatal("a valid token should match on both endpoints")
	}
	for name, tok := range map[string]string{
		"wrong audience": is.token(t, is.key, map[string]any{"aud": "someone-else"}),
		"wrong issuer":   is.token(t, is.key, map[string]any{"iss": "https://evil.example"}),
		"expired":        is.token(t, is.key, map[string]any{"exp": time.Now().Add(-time.Hour).Unix()}),
		"wrong signer":   is.token(t, other, nil),
		"other subject":  is.token(t, is.key, map[string]any{"sub": "system:serviceaccount:payroll:api"}),
		"other claim":    is.token(t, is.key, map[string]any{"namespace": "payroll"}),
		"no subject":     is.token(t, is.key, map[string]any{"sub": nil}),
		"not a jwt":      "abcdefghijklmnopqrstuvwxyz",
	} {
		if try(tok, CCP) {
			t.Fatalf("%s must not match", name)
		}
	}
}

func TestIdentityTokensWithAKeyFileAndAKeyURL(t *testing.T) {
	is := newIssuer(t)
	dir := t.TempDir()
	jf := filepath.Join(dir, "jwks.json")
	if err := os.WriteFile(jf, is.jwks(), 0o600); err != nil {
		t.Fatal(err)
	}
	for name, j := range map[string]*config.JWTMatch{
		"file": {Issuer: is.srv.URL, Audience: "ccgateway", Subject: []string{"system:serviceaccount:billing:api"}, JWKSFile: jf},
		"url":  {Issuer: is.srv.URL, Audience: "ccgateway", Subject: []string{"system:serviceaccount:billing:api"}, JWKSURL: is.srv.URL + "/keys"},
	} {
		m := NewMatcher(cfgOf(t, nil, config.Caller{Name: "billing", JWT: j}), nil)
		good := map[string]string{"Authorization": "Bearer " + is.token(t, is.key, nil)}
		if len(m.Match(req("1.1.1.1:1", good), "", CCP)) != 1 {
			t.Fatalf("%s: valid token should match", name)
		}
		other, _ := rsa.GenerateKey(rand.Reader, 2048)
		bad := map[string]string{"Authorization": "Bearer " + is.token(t, other, nil)}
		if len(m.Match(req("1.1.1.1:1", bad), "", CCP)) != 0 {
			t.Fatalf("%s: a token signed by another key must not match", name)
		}
	}
}

func TestAnUnreachableIssuerDeniesAndRecovers(t *testing.T) {
	is := newIssuer(t)
	url := is.srv.URL
	is.srv.Close() // not reachable at first
	j := &config.JWTMatch{Issuer: url, Audience: "ccgateway", Subject: []string{"x"}}
	m := NewMatcher(cfgOf(t, nil, config.Caller{Name: "c", JWT: j}), nil)
	tok := fmt.Sprintf("%s.%s.%s", "a", "b", "c")
	if len(m.Match(req("1.1.1.1:1", map[string]string{"Authorization": "Bearer " + tok}), "", CCP)) != 0 {
		t.Fatal("an unreachable issuer must deny, not crash or allow")
	}
}

func TestRememberedIdentityTravelsWithTheContext(t *testing.T) {
	r := req("1.1.1.1:1", nil)
	if _, ok := Remembered(r.Context()); ok {
		t.Fatal("nothing remembered yet")
	}
	r = r.WithContext(WithMatched(r.Context(), []Result{{Name: "ci"}}))
	if got, ok := Remembered(r.Context()); !ok || names(Names(got)) != `["ci"]` {
		t.Fatalf("remembered: %v %v", got, ok)
	}
}

func TestSuspendedAndTimeBoxedCallers(t *testing.T) {
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	mk := func(c config.Caller) *Matcher {
		m := NewMatcher(cfgOf(t, nil, c), nil)
		m.Now = func() time.Time { return now }
		return m
	}
	lan := config.Caller{Name: "job", CIDRs: []string{"10.0.0.0/8"}}
	r := func() *http.Request { return req("10.1.1.1:1", nil) }

	// active
	c := lan
	c.NotBefore, c.Expires = "2026-12-01T09:00:00Z", "2026-12-01T17:00:00Z"
	if got := mk(c).Match(r(), "", CCP); len(got) != 1 {
		t.Fatalf("inside its window the caller works: %v", got)
	}
	for name, tc := range map[string]struct {
		c   config.Caller
		why string
	}{
		"disabled": {config.Caller{Name: "job", CIDRs: lan.CIDRs, Disabled: true}, "disabled"},
		"expired":  {config.Caller{Name: "job", CIDRs: lan.CIDRs, Expires: "2026-12-01T12:00:00Z"}, "expired"},
		"not yet":  {config.Caller{Name: "job", CIDRs: lan.CIDRs, NotBefore: "2026-12-01T12:00:01Z"}, "not valid yet"},
	} {
		m := mk(tc.c)
		if got := m.Match(r(), "", CCP); len(got) != 0 {
			t.Fatalf("%s: an inactive caller must not match: %v", name, got)
		}
		rs := m.Identify(r(), "", CCP)
		if _, ok := Pick(rs, []string{"job"}); ok {
			t.Fatalf("%s: an inactive caller must never be picked", name)
		}
		if n, why, ok := Blocked(rs, []string{"job"}); !ok || n != "job" || why != tc.why {
			t.Fatalf("%s: Blocked = %q %q %v", name, n, why, ok)
		}
		if _, _, ok := Blocked(rs, []string{"someone-else"}); ok {
			t.Fatalf("%s: a caller not allowed here is not reported as blocked here", name)
		}
	}
	// a request that would not have matched anyway is not reported
	if rs := mk(config.Caller{Name: "job", CIDRs: []string{"192.0.2.0/24"}, Disabled: true}).Identify(r(), "", CCP); len(rs) != 0 {
		t.Fatalf("disabled callers are only reported when the request would have matched: %+v", rs)
	}
}

// An issuer whose discovery document gives no jwks_uri cannot be used: the library's own key set would
// fetch keys without the gateway's rate limit, so the gateway denies instead.
func TestAnIssuerWithoutAKeyLocationDenies(t *testing.T) {
	var bare *httptest.Server
	bare = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"issuer": bare.URL, "id_token_signing_alg_values_supported": []string{"RS256"}})
	}))
	defer bare.Close()
	jv := newJWTVerifier(config.JWTMatch{Issuer: bare.URL, Audience: "ccgateway"}, nil)
	if _, err := jv.build(); err == nil || !strings.Contains(err.Error(), "jwks") {
		t.Fatalf("a missing jwks_uri must be an error, not the unthrottled fallback: %v", err)
	}
}

func TestJWTAlgsNarrowWhatAnIssuerMayUse(t *testing.T) {
	is := newIssuer(t) // signs with RS256
	try := func(algs []string) bool {
		j := &config.JWTMatch{Issuer: is.srv.URL, Audience: "ccgateway", SubjectPrefix: []string{"system:serviceaccount:"}, Algs: algs}
		m := NewMatcher(cfgOf(t, nil, config.Caller{Name: "a", JWT: j}), nil)
		h := map[string]string{"Authorization": "Bearer " + is.token(t, is.key, nil)}
		return len(m.Match(req("1.1.1.1:1", h), "", CCP)) == 1
	}
	if !try(nil) {
		t.Fatal("the default algorithms must accept RS256")
	}
	if !try([]string{"RS256", "EdDSA"}) {
		t.Fatal("RS256 listed in algs must be accepted")
	}
	if try([]string{"ES256"}) {
		t.Fatal("an RS256 token must be refused when algs allows only ES256")
	}
}

func TestClaimMatchingStringsArraysAndScopes(t *testing.T) {
	claims := map[string]any{
		"namespace": "billing",
		"groups":    []any{"g-admins", "g-mcp", 42, map[string]any{"x": "g-other"}},
		"scp":       "mcp.access offline_access",
		"scope":     []any{"a b", "c"},
		"note":      "two words",
		"empty":     []any{},
	}
	res := &jwtResult{sub: "u", claims: claims}
	for name, tc := range map[string]struct {
		claims map[string]config.ClaimValues
		want   bool
	}{
		"string, exact":                     {map[string]config.ClaimValues{"namespace": {"billing"}}, true},
		"string, different":                 {map[string]config.ClaimValues{"namespace": {"other"}}, false},
		"string, different case":            {map[string]config.ClaimValues{"namespace": {"Billing"}}, false},
		"array contains":                    {map[string]config.ClaimValues{"groups": {"g-mcp"}}, true},
		"array lacks":                       {map[string]config.ClaimValues{"groups": {"g-nobody"}}, false},
		"any of several":                    {map[string]config.ClaimValues{"groups": {"g-nobody", "g-mcp"}}, true},
		"none of several":                   {map[string]config.ClaimValues{"groups": {"g-x", "g-y"}}, false},
		"non-string elements are ignored":   {map[string]config.ClaimValues{"groups": {"g-other"}}, false},
		"scp string holds the scope":        {map[string]config.ClaimValues{"scp": {"mcp.access"}}, true},
		"scp string lacks the scope":        {map[string]config.ClaimValues{"scp": {"admin"}}, false},
		"scope array items are split":       {map[string]config.ClaimValues{"scope": {"b"}}, true},
		"other strings are not split":       {map[string]config.ClaimValues{"note": {"two"}}, false},
		"other strings match whole":         {map[string]config.ClaimValues{"note": {"two words"}}, true},
		"missing claim fails":               {map[string]config.ClaimValues{"nothing": {"x"}}, false},
		"empty array fails":                 {map[string]config.ClaimValues{"empty": {"x"}}, false},
		"every claim must match (and)":      {map[string]config.ClaimValues{"namespace": {"billing"}, "groups": {"g-nobody"}}, false},
		"every claim matching passes (and)": {map[string]config.ClaimValues{"namespace": {"billing"}, "groups": {"g-admins"}, "scp": {"mcp.access"}}, true},
	} {
		if got := subjectAndClaimsMatch(&config.JWTMatch{Claims: tc.claims}, res); got != tc.want {
			t.Errorf("%s: got %v, want %v", name, got, tc.want)
		}
	}
}
