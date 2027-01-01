package config

import (
	"strings"
	"testing"
)

func validate(c Config) error { return c.Validate() }

func TestCallerIdentifierRules(t *testing.T) {
	jwt := func(m JWTMatch) *JWTMatch { return &m }
	cases := []struct {
		name    string
		caller  Caller
		wantErr string
	}{
		{"cidr", Caller{Name: "a", CIDRs: []string{"10.0.0.0/8"}}, ""},
		{"san dns", Caller{Name: "a", CertDNS: []string{"x.example.com"}}, ""},
		{"token env", Caller{Name: "a", TokenEnv: "BILLING_TOKEN"}, ""},
		{"token file", Caller{Name: "a", TokenFile: "/run/secrets/t"}, ""},
		{"nothing", Caller{Name: "a"}, "at least one identifier"},
		{"token value pasted as the env name", Caller{Name: "a", TokenEnv: "s3cr3t-value-0123456789abcdef"}, "NAME of an environment variable"},
		{"both token sources", Caller{Name: "a", TokenEnv: "T", TokenFile: "/f"}, "not both"},
		{"uri prefix without slash", Caller{Name: "a", CertURIPrefix: []string{"spiffe://x/ns/a"}}, "ending in a slash"},
		{"uri prefix", Caller{Name: "a", CertURIPrefix: []string{"spiffe://x/ns/a/"}}, ""},
		{"jwt ok", Caller{Name: "a", JWT: jwt(JWTMatch{Issuer: "https://oidc.example", Audience: "gw", SubjectPrefix: []string{"system:serviceaccount:a:"}})}, ""},
		{"jwt algs ok", Caller{Name: "a", JWT: jwt(JWTMatch{Issuer: "https://oidc.example", Audience: "gw", Subject: []string{"x"}, Algs: []string{"ES256", "EdDSA"}})}, ""},
		{"jwt alg none", Caller{Name: "a", JWT: jwt(JWTMatch{Issuer: "https://oidc.example", Audience: "gw", Subject: []string{"x"}, Algs: []string{"none"}})}, "not a supported algorithm"},
		{"jwt alg hmac", Caller{Name: "a", JWT: jwt(JWTMatch{Issuer: "https://oidc.example", Audience: "gw", Subject: []string{"x"}, Algs: []string{"HS256"}})}, "not a supported algorithm"},
		{"jwt accepts everyone", Caller{Name: "a", JWT: jwt(JWTMatch{Issuer: "https://oidc.example", Audience: "gw"})}, "otherwise every token"},
		{"jwt no audience", Caller{Name: "a", JWT: jwt(JWTMatch{Issuer: "https://oidc.example", Subject: []string{"x"}})}, "issuer and audience"},
		{"jwt http issuer", Caller{Name: "a", JWT: jwt(JWTMatch{Issuer: "http://oidc.example", Audience: "gw", Subject: []string{"x"}})}, "must be https"},
		{"jwt loopback http issuer (tests)", Caller{Name: "a", JWT: jwt(JWTMatch{Issuer: "http://127.0.0.1:9", Audience: "gw", Subject: []string{"x"}})}, ""},
		{"jwt both key sources", Caller{Name: "a", JWT: jwt(JWTMatch{Issuer: "https://o.example", Audience: "gw", Subject: []string{"x"}, JWKSURL: "https://o.example/k", JWKSFile: "/k"})}, "not both"},
		{"jwt http key url", Caller{Name: "a", JWT: jwt(JWTMatch{Issuer: "https://o.example", Audience: "gw", Subject: []string{"x"}, JWKSURL: "http://o.example/k"})}, "jwks_url must be https"},
	}
	for _, tc := range cases {
		err := validate(Config{Callers: []Caller{tc.caller}})
		switch {
		case tc.wantErr == "" && err != nil:
			t.Fatalf("%s: unexpected error %v", tc.name, err)
		case tc.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErr)):
			t.Fatalf("%s: error %v, want it to mention %q", tc.name, err, tc.wantErr)
		}
	}
}

func TestTrustedProxiesAndProxyProtocol(t *testing.T) {
	ok := Config{TrustedProxies: []string{"10.0.0.0/8", "203.0.113.7", "2001:db8::1"}}
	if err := ok.Validate(); err != nil || len(ok.TrustedNets()) != 3 {
		t.Fatalf("valid trusted proxies: %v (%d nets)", err, len(ok.TrustedNets()))
	}
	if err := (&Config{TrustedProxies: []string{"not-an-ip"}}).Validate(); err == nil {
		t.Fatal("a bad trusted proxy must be rejected")
	}
	c := Config{CCP: CCPConfig{ProxyProtocol: true}}
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "trusted_proxies") {
		t.Fatalf("proxy_protocol without trusted_proxies must be refused, got %v", err)
	}
	c = Config{Proxy: ProxyConfig{ProxyProtocol: true}, TrustedProxies: []string{"10.0.0.0/8"}}
	if err := c.Validate(); err != nil {
		t.Fatalf("proxy_protocol with trusted_proxies: %v", err)
	}
}

func TestAuditSettingsAreValidated(t *testing.T) {
	if err := validate(Config{Callers: []Caller{{Name: "a", CIDRs: []string{"10.0.0.0/8"}, AuditClaims: []string{"run_id"}}}}); err == nil || !strings.Contains(err.Error(), "needs jwt") {
		t.Fatalf("audit_claims without a jwt must be refused: %v", err)
	}
	j := &JWTMatch{Issuer: "https://o.example", Audience: "gw", Subject: []string{"x"}}
	if err := validate(Config{Callers: []Caller{{Name: "a", JWT: j, AuditClaims: []string{"run_id"}}}}); err != nil {
		t.Fatalf("audit_claims with a jwt: %v", err)
	}
	for _, bad := range [][]string{{"bad name"}, {"Authorization"}, {"cookie"}, {"Proxy-Authorization"}} {
		if err := validate(Config{AuditHeaders: bad}); err == nil {
			t.Fatalf("audit_headers %v must be refused", bad)
		}
	}
	if err := validate(Config{AuditHeaders: []string{"X-Agent-Id", "X-Task-Id"}}); err != nil {
		t.Fatal(err)
	}
}

func TestTimeBoxSettingsAreValidated(t *testing.T) {
	for name, tc := range map[string]struct {
		c    Caller
		want string
	}{
		"ok":        {Caller{Name: "a", CIDRs: []string{"10.0.0.0/8"}, NotBefore: "2026-12-01T09:00:00Z", Expires: "2026-12-02T09:00:00+01:00"}, ""},
		"bad time":  {Caller{Name: "a", CIDRs: []string{"10.0.0.0/8"}, Expires: "tomorrow"}, "RFC 3339"},
		"date only": {Caller{Name: "a", CIDRs: []string{"10.0.0.0/8"}, Expires: "2026-12-31"}, "RFC 3339"},
		"backwards": {Caller{Name: "a", CIDRs: []string{"10.0.0.0/8"}, NotBefore: "2026-12-02T00:00:00Z", Expires: "2026-12-01T00:00:00Z"}, "after not_before"},
	} {
		err := validate(Config{Callers: []Caller{tc.c}})
		switch {
		case tc.want == "" && err != nil:
			t.Fatalf("%s: %v", name, err)
		case tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)):
			t.Fatalf("%s: %v should mention %q", name, err, tc.want)
		}
	}
}

func TestApprovalSettingsAreValidated(t *testing.T) {
	for name, tc := range map[string]struct {
		a    Approval
		want string
	}{
		"off":            {Approval{}, ""},
		"required":       {Approval{Required: true}, ""},
		"with ttl":       {Approval{Required: true, GrantTTL: "30m", Uses: 3}, ""},
		"ttl without it": {Approval{GrantTTL: "30m"}, "only apply with approval.required"},
		"bad ttl":        {Approval{Required: true, GrantTTL: "soon"}, "grant_ttl"},
		"ttl too long":   {Approval{Required: true, GrantTTL: "48h"}, "between 1s and 24h"},
		"negative uses":  {Approval{Required: true, Uses: -1}, "uses"},
	} {
		err := tc.a.Validate("x")
		switch {
		case tc.want == "" && err != nil:
			t.Fatalf("%s: %v", name, err)
		case tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)):
			t.Fatalf("%s: %v should mention %q", name, err, tc.want)
		}
	}
	if d, _ := (Approval{Required: true}).TTL(); d != 15*60*1e9 {
		t.Fatalf("default grant is 15 minutes, got %v", d)
	}
}

func TestCCPAccountAttributesAreChecked(t *testing.T) {
	ok := Config{Providers: []ProviderConfig{{Name: "p", Type: "t"}}, Accounts: []CCPAccount{{Safe: "S", Object: "o", Provider: "p", Database: "orders", PolicyID: "x"}}}
	if err := ok.Validate(); err != nil {
		t.Fatal(err)
	}
	bad := Config{Providers: ok.Providers, Accounts: []CCPAccount{{Safe: "S", Object: "o", Provider: "p", Address: "a" + string(rune(10)) + "b"}}}
	if err := bad.Validate(); err == nil {
		t.Fatal("a control character in an attribute must be refused")
	}
}

func TestAdminAPISettingsAreValidated(t *testing.T) {
	admin := func(a AdminAPIConfig) Config {
		return Config{Admin: AdminConfig{Listen: "127.0.0.1:9443", Insecure: true, API: a}}
	}
	good := AdminAPIConfig{Issuer: "https://login.example.com", Audience: "ccgateway-api"}
	if err := (func() error { c := admin(good); return c.Validate() })(); err != nil {
		t.Fatalf("API-only access (no console token) is allowed: %v", err)
	}
	r, w, a := good.Scopes()
	if r != "ccgateway.read" || w != "ccgateway.write" || a != "ccgateway.approve" {
		t.Fatalf("defaults: %s %s %s", r, w, a)
	}
	for name, tc := range map[string]struct {
		mut  func(*AdminAPIConfig)
		want string
	}{
		"no audience":      {func(a *AdminAPIConfig) { a.Audience = "" }, "issuer and audience"},
		"http issuer":      {func(a *AdminAPIConfig) { a.Issuer = "http://login.example.com" }, "https"},
		"both key sources": {func(a *AdminAPIConfig) { a.JWKSURL = "https://x.example/k"; a.JWKSFile = "/k" }, "not both"},
		"http token url":   {func(a *AdminAPIConfig) { a.TokenURL = "http://x.example/t" }, "https"},
		"space in a scope": {func(a *AdminAPIConfig) { a.ScopeRead = "read it" }, "spaces"},
		"same scope twice": {func(a *AdminAPIConfig) { a.ScopeRead, a.ScopeWrite = "x", "x" }, "different"},
	} {
		a := good
		tc.mut(&a)
		c := admin(a)
		if err := c.Validate(); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Fatalf("%s: %v should mention %q", name, err, tc.want)
		}
	}
	if err := (func() error {
		c := Config{Admin: AdminConfig{API: good}}
		return c.Validate()
	})(); err == nil || !strings.Contains(err.Error(), "admin.listen") {
		t.Fatalf("the API is served by the admin listener: %v", err)
	}
	if err := (func() error {
		c := admin(AdminAPIConfig{Audience: "x"})
		c.Admin.TokenEnv = "GW_TOKEN"
		return c.Validate()
	})(); err == nil || !strings.Contains(err.Error(), "no issuer") {
		t.Fatalf("settings without an issuer: %v", err)
	}
}

func TestAuditSinkSettingsAreValidated(t *testing.T) {
	for name, tc := range map[string]struct {
		s    AuditSink
		want string
	}{
		"webhook ok":            {AuditSink{Type: "webhook", URL: "https://siem.example.com/ingest", TokenEnv: "SIEM_TOKEN", Prefix: "Bearer "}, ""},
		"webhook loopback http": {AuditSink{Type: "webhook", URL: "http://127.0.0.1:9000/x"}, ""},
		"syslog ok":             {AuditSink{Type: "syslog", Address: "syslog.example.com:6514"}, ""},
		"syslog udp ok":         {AuditSink{Type: "syslog", Network: "udp", Address: "10.0.0.5:514", Facility: "authpriv"}, ""},
		"no type":               {AuditSink{}, "type must be"},
		"http webhook":          {AuditSink{Type: "webhook", URL: "http://siem.example.com/x"}, "must be https"},
		"credentials in url":    {AuditSink{Type: "webhook", URL: "https://u:p@siem.example.com/x"}, "must not carry credentials"},
		"pasted token":          {AuditSink{Type: "webhook", URL: "https://siem.example.com/x", TokenEnv: "abc-def-0123456789-real-token"}, "NAME of an environment variable"},
		"both token sources":    {AuditSink{Type: "webhook", URL: "https://s.example.com/x", TokenEnv: "T", TokenFile: "/f"}, "not both"},
		"prefix without token":  {AuditSink{Type: "webhook", URL: "https://s.example.com/x", Prefix: "Bearer "}, "need token_env"},
		"bad format":            {AuditSink{Type: "webhook", URL: "https://s.example.com/x", Format: "xml"}, "format"},
		"syslog no address":     {AuditSink{Type: "syslog"}, "needs address"},
		"syslog bad network":    {AuditSink{Type: "syslog", Address: "h:1", Network: "sctp"}, "network"},
		"syslog bad facility":   {AuditSink{Type: "syslog", Address: "h:1", Facility: "nope"}, "facility"},
		"syslog with webhook":   {AuditSink{Type: "syslog", Address: "h:1", URL: "https://x.example"}, "webhook sink"},
		"webhook with syslog":   {AuditSink{Type: "webhook", URL: "https://x.example/y", Facility: "local0"}, "syslog sink"},
		"queue too small":       {AuditSink{Type: "syslog", Address: "h:1", Queue: 5}, "queue"},
		"bad interval":          {AuditSink{Type: "syslog", Address: "h:1", FlushInterval: "1ms"}, "flush_interval"},
	} {
		c := Config{AuditSinks: []AuditSink{tc.s}}
		err := c.Validate()
		switch {
		case tc.want == "" && err != nil:
			t.Fatalf("%s: %v", name, err)
		case tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)):
			t.Fatalf("%s: %v should mention %q", name, err, tc.want)
		}
	}
}

func TestTLSKeyExchangeIsValidated(t *testing.T) {
	for _, ok := range []string{"", "default", "classical-only", "pq-required"} {
		if err := validate(Config{TLS: TLSConfig{KeyExchange: ok}}); err != nil {
			t.Fatalf("%q: %v", ok, err)
		}
	}
	if err := validate(Config{TLS: TLSConfig{KeyExchange: "kyber"}}); err == nil || !strings.Contains(err.Error(), "key_exchange") {
		t.Fatalf("an unknown key_exchange must be refused: %v", err)
	}
}

func TestSpiffeSettingsAreValidated(t *testing.T) {
	td := func(m func(*SpiffeTrustDomain)) *SpiffeConfig {
		t := SpiffeTrustDomain{Name: "example.org", BundleEndpoint: "https://spire.example.org:8443"}
		if m != nil {
			m(&t)
		}
		return &SpiffeConfig{TrustDomains: []SpiffeTrustDomain{t}}
	}
	sp := func(m SpiffeMatch) Caller { return Caller{Name: "a", Spiffe: &m} }
	cases := []struct {
		name    string
		cfg     *SpiffeConfig
		caller  Caller
		wantErr string
	}{
		{"endpoint", td(nil), sp(SpiffeMatch{ID: []string{"spiffe://example.org/a"}}), ""},
		{"file", td(func(t *SpiffeTrustDomain) { t.BundleEndpoint, t.BundleFile = "", "/run/b.json" }), sp(SpiffeMatch{IDPrefix: []string{"spiffe://example.org/a/"}}), ""},
		{"no source", td(func(t *SpiffeTrustDomain) { t.BundleEndpoint = "" }), sp(SpiffeMatch{ID: []string{"spiffe://example.org/a"}}), "exactly one of bundle_endpoint"},
		{"both sources", td(func(t *SpiffeTrustDomain) { t.BundleFile = "/b" }), sp(SpiffeMatch{ID: []string{"spiffe://example.org/a"}}), "exactly one"},
		{"http endpoint", td(func(t *SpiffeTrustDomain) { t.BundleEndpoint = "http://x" }), sp(SpiffeMatch{ID: []string{"spiffe://example.org/a"}}), "https"},
		{"max_stale too small", td(func(t *SpiffeTrustDomain) { t.MaxStale = "5s" }), sp(SpiffeMatch{ID: []string{"spiffe://example.org/a"}}), "max_stale"},
		{"rule without a section", nil, sp(SpiffeMatch{ID: []string{"spiffe://example.org/a"}}), "spiffe"},
		{"id in an unknown trust domain", td(nil), sp(SpiffeMatch{ID: []string{"spiffe://other.example/a"}}), "trust domain"},
		{"prefix without slash", td(nil), sp(SpiffeMatch{IDPrefix: []string{"spiffe://example.org/a"}}), "slash"},
		{"empty rule", td(nil), sp(SpiffeMatch{}), "spiffe"},
	}
	for _, tc := range cases {
		err := validate(Config{Spiffe: tc.cfg, Callers: []Caller{tc.caller}})
		switch {
		case tc.wantErr == "" && err != nil:
			t.Fatalf("%s: unexpected error %v", tc.name, err)
		case tc.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErr)):
			t.Fatalf("%s: error %v, want it to mention %q", tc.name, err, tc.wantErr)
		}
	}
}

func TestWorkloadAPIAndTLSSpiffeAreValidated(t *testing.T) {
	wl := &SpiffeConfig{WorkloadAPI: "tcp://127.0.0.1:8081"}
	ccp := func(m func(*CCPConfig)) CCPConfig {
		c := CCPConfig{Listen: ":8443", TLSSpiffe: true}
		if m != nil {
			m(&c)
		}
		return c
	}
	cases := []struct {
		name    string
		cfg     Config
		wantErr string
	}{
		{"workload API alone", Config{Spiffe: wl}, ""},
		{"workload API with a bad address", Config{Spiffe: &SpiffeConfig{WorkloadAPI: "/run/spire/agent.sock"}}, "workload_api"},
		{"a tcp address that is not an IP", Config{Spiffe: &SpiffeConfig{WorkloadAPI: "tcp://agent:8081"}}, "workload_api"},
		{"neither source", Config{Spiffe: &SpiffeConfig{JWTAudience: "x"}}, "workload_api or at least one"},
		{"tls_spiffe on ccp", Config{Spiffe: wl, CCP: ccp(nil)}, ""},
		{"tls_spiffe without a workload API", Config{Spiffe: &SpiffeConfig{TrustDomains: []SpiffeTrustDomain{{Name: "example.org", BundleFile: "/b"}}}, CCP: ccp(nil)}, "spiffe.workload_api"},
		{"tls_spiffe without a spiffe section", Config{CCP: ccp(nil)}, "spiffe.workload_api"},
		{"tls_spiffe with a certificate", Config{Spiffe: wl, CCP: ccp(func(c *CCPConfig) { c.CertFile, c.KeyFile = "/c", "/k" })}, "replaces tls_cert"},
		{"tls_spiffe with insecure_http", Config{Spiffe: wl, CCP: ccp(func(c *CCPConfig) { c.Insecure = true })}, "insecure_http"},
		{"tls_spiffe on reverse", Config{Spiffe: wl, Reverse: ReverseConfig{Listen: ":8444", TLSSpiffe: true}}, ""},
		{"reverse tls_spiffe without a workload API", Config{Reverse: ReverseConfig{Listen: ":8444", TLSSpiffe: true}}, "spiffe.workload_api"},
		{"reverse tls_spiffe with no listener", Config{Spiffe: wl, Reverse: ReverseConfig{TLSSpiffe: true}}, "no listen"},
		{"ccp still needs a certificate otherwise", Config{CCP: CCPConfig{Listen: ":8443"}}, "tls_spiffe"},
	}
	for _, tc := range cases {
		err := validate(tc.cfg)
		switch {
		case tc.wantErr == "" && err != nil:
			t.Errorf("%s: unexpected error %v", tc.name, err)
		case tc.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErr)):
			t.Errorf("%s: error %v, want it to mention %q", tc.name, err, tc.wantErr)
		}
	}
	// With a Workload API the trust domains are learned at run time, so a caller may name any trust domain.
	c := Config{Spiffe: wl, Callers: []Caller{{Name: "a", Spiffe: &SpiffeMatch{ID: []string{"spiffe://partner.example/a"}, IDPrefix: []string{"spiffe://example.org/ns/x/"}}}}}
	if err := validate(c); err != nil {
		t.Errorf("a caller in a federated trust domain: %v", err)
	}
}
