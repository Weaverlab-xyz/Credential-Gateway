package identity

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/Weaverlab-xyz/Credential-Gateway/internal/config"
	"github.com/Weaverlab-xyz/Credential-Gateway/internal/spiffe"
	"github.com/Weaverlab-xyz/Credential-Gateway/internal/spiffe/spiffetest"
)

func spiffeCfg(t *testing.T, d *spiffetest.Domain, callers ...config.Caller) *config.Config {
	t.Helper()
	c := &config.Config{Callers: callers, Spiffe: &config.SpiffeConfig{
		JWTAudience:  "gw",
		TrustDomains: []config.SpiffeTrustDomain{{Name: d.Name, BundleFile: d.WriteBundle(t, filepath.Join(t.TempDir()))}},
	}}
	if err := c.Validate(); err != nil {
		t.Fatalf("config: %v", err)
	}
	t.Cleanup(spiffe.Reset)
	return c
}

func TestSpiffeCallersMatchByIDOverMTLSAndBearer(t *testing.T) {
	d := spiffetest.NewDomain(t, "example.org")
	m := NewMatcher(spiffeCfg(t, d,
		config.Caller{Name: "planner", Spiffe: &config.SpiffeMatch{ID: []string{"spiffe://example.org/agent/planner"}}},
		config.Caller{Name: "agents", Spiffe: &config.SpiffeMatch{IDPrefix: []string{"spiffe://example.org/agent/a/"}}},
	), nil)

	x := func(path string, opts ...spiffetest.Opt) []Result {
		c, _ := d.SVID(t, path, opts...)
		r := req("1.1.1.1:1", nil)
		r.TLS = tlsState(c, true)
		return m.Identify(r, "", CCP)
	}
	if got := x("/agent/planner"); len(got) != 1 || got[0].Name != "planner" || got[0].Actor.Subject != "spiffe://example.org/agent/planner" || len(got[0].Actor.Via) == 0 {
		t.Fatalf("an exact SVID: %+v", got)
	}
	if got := x("/agent/a/one"); len(got) != 1 || got[0].Name != "agents" {
		t.Fatalf("a prefix match: %+v", got)
	}
	if got := x("/agent/ab"); len(got) != 0 {
		t.Fatalf("the prefix must end at a slash: %+v", got)
	}
	if got := x("/agent/planner", spiffetest.Expired); len(got) != 0 {
		t.Fatalf("an expired SVID matched: %+v", got)
	}

	bearer := func(tok string) []Result {
		return m.Identify(req("1.1.1.1:1", map[string]string{"Authorization": "Bearer " + tok}), "", CCP)
	}
	good := d.JWT(t, "/agent/planner", []string{"gw"}, time.Hour)
	got := bearer(good)
	if len(got) != 1 || got[0].Name != "planner" || got[0].Until.IsZero() {
		t.Fatalf("a JWT-SVID: %+v", got)
	}
	if len(bearer(d.JWT(t, "/agent/planner", []string{"other"}, time.Hour))) != 0 {
		t.Fatal("a JWT-SVID for another audience matched")
	}
	if len(bearer(d.JWT(t, "/agent/planner", []string{"gw"}, -time.Hour))) != 0 {
		t.Fatal("an expired JWT-SVID matched")
	}
	if len(bearer(spiffetest.NewDomain(t, "example.org").JWT(t, "/agent/planner", []string{"gw"}, time.Hour))) != 0 {
		t.Fatal("a JWT-SVID signed by an unknown key matched")
	}
}

func TestACertificateFromAnotherAuthorityDoesNotMatchSpiffeRules(t *testing.T) {
	d := spiffetest.NewDomain(t, "example.org")
	m := NewMatcher(spiffeCfg(t, d,
		config.Caller{Name: "planner", Spiffe: &config.SpiffeMatch{ID: []string{"spiffe://example.org/agent/planner"}}},
		config.Caller{Name: "legacy", CertURI: []string{"spiffe://example.org/agent/planner"}},
	), nil)
	rogue := spiffetest.NewDomain(t, "example.org") // same name, different keys
	c, _ := rogue.SVID(t, "/agent/planner")
	r := req("1.1.1.1:1", nil)
	r.TLS = tlsState(c, true) // a permissive listener pool could have let it through the handshake
	if got := m.Identify(r, "", CCP); len(got) != 0 {
		t.Fatalf("a look-alike certificate matched: %+v", got)
	}
	ok, _ := d.SVID(t, "/agent/planner")
	r = req("1.1.1.1:1", nil)
	r.TLS = tlsState(ok, true)
	if got := m.Identify(r, "", CCP); len(got) != 2 {
		t.Fatalf("the real one should match both rules: %+v", got)
	}
}
