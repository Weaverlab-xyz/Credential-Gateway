package config

import (
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"
)

func TestParseCacheDuration(t *testing.T) {
	for in, want := range map[string]struct {
		d   time.Duration
		set bool
	}{
		"":    {0, false},
		"  ":  {0, false},
		"off": {0, true},
		"OFF": {0, true},
		"0":   {0, true},
		"5m":  {5 * time.Minute, true},
		"90s": {90 * time.Second, true},
	} {
		d, set, err := ParseCacheDuration(in)
		if err != nil || d != want.d || set != want.set {
			t.Errorf("%q => %v %v %v", in, d, set, err)
		}
	}
	for _, bad := range []string{"soon", "5", "-1m", "1x"} {
		if _, _, err := ParseCacheDuration(bad); err == nil {
			t.Errorf("%q should be rejected", bad)
		}
	}
}

func TestCachePolicyValidation(t *testing.T) {
	yes := true
	for name, tc := range map[string]struct {
		p       CachePolicy
		wantErr string
	}{
		"empty inherits":        {CachePolicy{}, ""},
		"plain ttl":             {CachePolicy{TTL: "5m"}, ""},
		"off":                   {CachePolicy{TTL: "off"}, ""},
		"ahead inside ttl":      {CachePolicy{TTL: "5m", RefreshAhead: "30s", Conditional: &yes}, ""},
		"exactly the limit":     {CachePolicy{TTL: "24h"}, ""},
		"over the limit":        {CachePolicy{TTL: "25h"}, "limit"},
		"garbage ttl":           {CachePolicy{TTL: "forever"}, "not a duration"},
		"negative ttl":          {CachePolicy{TTL: "-5m"}, "negative"},
		"ahead not inside ttl":  {CachePolicy{TTL: "30s", RefreshAhead: "30s"}, "shorter than ttl"},
		"ahead longer than ttl": {CachePolicy{TTL: "30s", RefreshAhead: "5m"}, "shorter than ttl"},
		"garbage ahead":         {CachePolicy{RefreshAhead: "x"}, "refresh_ahead"},
	} {
		t.Run(name, func(t *testing.T) {
			err := tc.p.Validate("thing")
			switch {
			case tc.wantErr == "" && err != nil:
				t.Fatalf("unexpected: %v", err)
			case tc.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErr)):
				t.Fatalf("want %q, got %v", tc.wantErr, err)
			}
		})
	}
}

func TestSafeAndAccountCacheSettingsAreValidatedAtLoad(t *testing.T) {
	good := `
providers:
  - {name: ps, type: passwordsafe, cache_ttl: 5m, cache_refresh_ahead: 30s}
callers: [{name: app, cidrs: ["10.0.0.0/8"]}]
ccp_accounts:
  - {safe: Prod, object: db, provider: ps, callers: [app], cache: {ttl: 1m}}
`
	var c Config
	if err := yaml.Unmarshal([]byte(good), &c); err != nil {
		t.Fatal(err)
	}
	if err := c.Validate(); err != nil {
		t.Fatalf("valid cache settings were rejected: %v", err)
	}
	if got := c.Providers[0].CachePolicy(); got.TTL != "5m" || got.RefreshAhead != "30s" {
		t.Fatalf("the Safe's flat cache_* fields should form its default policy: %+v", got)
	}
	for name, bad := range map[string]string{
		"safe ttl too long": strings.Replace(good, "cache_ttl: 5m", "cache_ttl: 48h", 1),
		"safe bad ahead":    strings.Replace(good, "cache_refresh_ahead: 30s", "cache_refresh_ahead: 10m", 1),
		"account bad ttl":   strings.Replace(good, "ttl: 1m", "ttl: never", 1),
	} {
		var b Config
		if err := yaml.Unmarshal([]byte(bad), &b); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if err := b.Validate(); err == nil {
			t.Errorf("%s: an invalid cache setting must be refused at load, not discovered at runtime", name)
		}
	}
}
