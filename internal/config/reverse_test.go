package config

import (
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

func TestReverseListenerSettingsAreValidated(t *testing.T) {
	cases := map[string]struct {
		r    ReverseConfig
		want string
	}{
		"settings without listen": {ReverseConfig{AllowedOrigins: []string{"https://a.example"}}, "no listen address"},
		"no tls":                  {ReverseConfig{Listen: ":8443"}, "tls_cert and tls_key"},
		"origin with a path":      {ReverseConfig{Listen: ":8443", Insecure: true, AllowedOrigins: []string{"https://a.example/x"}}, "allowed_origins"},
		"origin not a url":        {ReverseConfig{Listen: ":8443", Insecure: true, AllowedOrigins: []string{"a.example"}}, "allowed_origins"},
		"bad life":                {ReverseConfig{Listen: ":8443", Insecure: true, MaxStreamLife: "soon"}, "max_stream_life"},
		"life too short":          {ReverseConfig{Listen: ":8443", Insecure: true, MaxStreamLife: "10s"}, "between 1m and 24h"},
		"life too long":           {ReverseConfig{Listen: ":8443", Insecure: true, MaxStreamLife: "48h"}, "between 1m and 24h"},
		"idle too short":          {ReverseConfig{Listen: ":8443", Insecure: true, StreamIdleTimeout: "5s"}, "stream_idle_timeout"},
		"idle too long":           {ReverseConfig{Listen: ":8443", Insecure: true, StreamIdleTimeout: "48h"}, "stream_idle_timeout"},
		"idle not a duration":     {ReverseConfig{Listen: ":8443", Insecure: true, StreamIdleTimeout: "soon"}, "stream_idle_timeout"},
	}
	for name, tc := range cases {
		c := Config{Reverse: tc.r}
		if err := c.Validate(); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Fatalf("%s: %v should mention %q", name, err, tc.want)
		}
	}
	ok := Config{Reverse: ReverseConfig{Listen: ":8443", CertFile: "c", KeyFile: "k", AllowedOrigins: []string{"https://app.example.com"}, MaxStreamLife: "2h"}}
	if err := ok.Validate(); err != nil {
		t.Fatalf("%v", err)
	}
	if ok.Reverse.StreamLife().Hours() != 2 || !ok.Reverse.OriginAllowed("HTTPS://APP.example.com") || ok.Reverse.OriginAllowed("https://evil.example") {
		t.Fatal("stream life and origin matching")
	}
	if (ReverseConfig{}).StreamLife().Hours() != 1 {
		t.Fatal("default stream life is an hour")
	}
}

func TestReverseOAuthIsValidated(t *testing.T) {
	const iss = "https://login.example.com/tenant/v2.0"
	callers := []Caller{{Name: "agent", JWT: &JWTMatch{Issuer: iss, Audience: "gw", Subject: []string{"a"}}}}
	ok := func(o *ReverseOAuth) Config {
		return Config{Callers: callers, Reverse: ReverseConfig{Listen: ":8443", Insecure: true, OAuth: o}}
	}
	for name, tc := range map[string]struct {
		o    *ReverseOAuth
		want string
	}{
		"plain http":          {&ReverseOAuth{PublicURL: "http://gw.example.com", AuthorizationServers: []string{iss}}, "public_url"},
		"path in public url":  {&ReverseOAuth{PublicURL: "https://gw.example.com/mcp", AuthorizationServers: []string{iss}}, "public_url"},
		"no public url":       {&ReverseOAuth{AuthorizationServers: []string{iss}}, "public_url"},
		"no servers":          {&ReverseOAuth{PublicURL: "https://gw.example.com"}, "at least one"},
		"server not https":    {&ReverseOAuth{PublicURL: "https://gw.example.com", AuthorizationServers: []string{"http://login.example.com"}}, "https"},
		"server is no issuer": {&ReverseOAuth{PublicURL: "https://gw.example.com", AuthorizationServers: []string{"https://other.example.com"}}, "not the jwt issuer"},
	} {
		c := ok(tc.o)
		if err := c.Validate(); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Fatalf("%s: %v should mention %q", name, err, tc.want)
		}
	}
	good := ok(&ReverseOAuth{PublicURL: "https://gw.example.com", AuthorizationServers: []string{iss}, Scopes: []string{"mcp.access"}})
	if err := good.Validate(); err != nil {
		t.Fatalf("%v", err)
	}
	none := Config{Callers: callers, Reverse: ReverseConfig{OAuth: &ReverseOAuth{PublicURL: "https://gw.example.com", AuthorizationServers: []string{iss}}}}
	if err := none.Validate(); err == nil || !strings.Contains(err.Error(), "no listen") {
		t.Fatalf("oauth without a listener: %v", err)
	}
}

func TestReverseOAuthPublicAddressSources(t *testing.T) {
	const iss = "https://login.example.com/tenant/v2.0"
	callers := []Caller{{Name: "agent", JWT: &JWTMatch{Issuer: iss, Audience: "gw", Subject: []string{"a"}}}}
	build := func(o ReverseOAuth) (Config, error) {
		o.AuthorizationServers = []string{iss}
		c := Config{Callers: callers, Reverse: ReverseConfig{Listen: ":8443", Insecure: true, OAuth: &o}}
		return c, c.Validate()
	}
	t.Setenv("GW_PUBLIC_URL", "https://gw.example.com:8443/")
	t.Setenv("GW_BAD_URL", "http://gw.example.com")
	for name, tc := range map[string]struct {
		o    ReverseOAuth
		want string
	}{
		"none":             {ReverseOAuth{}, "exactly one"},
		"two sources":      {ReverseOAuth{PublicURL: "https://a.example.com", PublicHosts: []string{"b.example.com"}}, "exactly one"},
		"env not set":      {ReverseOAuth{PublicURLEnv: "GW_NOT_SET_ANYWHERE"}, "is not set"},
		"env not https":    {ReverseOAuth{PublicURLEnv: "GW_BAD_URL"}, "https"},
		"host with a path": {ReverseOAuth{PublicHosts: []string{"gw.example.com/mcp"}}, "must be a host name"},
		"host with scheme": {ReverseOAuth{PublicHosts: []string{"https://gw.example.com"}}, "must be a host name"},
	} {
		if _, err := build(tc.o); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Fatalf("%s: %v should mention %q", name, err, tc.want)
		}
	}
	c, err := build(ReverseOAuth{PublicURLEnv: "GW_PUBLIC_URL"})
	if err != nil {
		t.Fatal(err)
	}
	if b, ok := c.Reverse.OAuth.BaseFor("anything"); !ok || b != "https://gw.example.com:8443" {
		t.Fatalf("env: %q %v", b, ok)
	}
	c, err = build(ReverseOAuth{PublicHosts: []string{"gw.example.com", "gw.example.com:8443"}})
	if err != nil {
		t.Fatal(err)
	}
	if b, ok := c.Reverse.OAuth.BaseFor("GW.example.com:8443"); !ok || b != "https://gw.example.com:8443" {
		t.Fatalf("hosts: %q %v", b, ok)
	}
	if _, ok := c.Reverse.OAuth.BaseFor("evil.example"); ok {
		t.Fatal("a host that is not listed must not be advertised")
	}
}

func TestJWTClaimValuesParseAndValidate(t *testing.T) {
	var c Config
	y := "callers:\n  - name: a\n    jwt:\n      issuer: https://i.example.com\n      audience: gw\n      claims:\n        tid: t-1\n        groups: [g-1, g-2]\n"
	if err := yaml.Unmarshal([]byte(y), &c); err != nil {
		t.Fatal(err)
	}
	cl := c.Callers[0].JWT.Claims
	if len(cl["tid"]) != 1 || cl["tid"][0] != "t-1" || len(cl["groups"]) != 2 {
		t.Fatalf("%v", cl)
	}
	out, err := yaml.Marshal(cl)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(out), "tid: t-1") || !strings.Contains(string(out), "- g-1") {
		t.Fatalf("a single value must stay a scalar and a list a list:\n%s", out)
	}
	if err := yaml.Unmarshal([]byte("claims:\n  x: {a: b}\n"), &struct {
		Claims map[string]ClaimValues `yaml:"claims"`
	}{}); err == nil {
		t.Fatal("a mapping is not a claim value")
	}
	for name, vals := range map[string]ClaimValues{"empty value": {""}, "no values": {}, "too many": make(ClaimValues, 65)} {
		for i := range vals {
			if vals[i] == "" && name == "too many" {
				vals[i] = "v"
			}
		}
		cfg := Config{Callers: []Caller{{Name: "a", JWT: &JWTMatch{Issuer: "https://i.example.com", Audience: "gw", Claims: map[string]ClaimValues{"g": vals}}}}}
		if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "jwt.claims.g") {
			t.Fatalf("%s: %v", name, err)
		}
	}
}
