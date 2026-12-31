package identity

import (
	"crypto/x509"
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

// A device (X.509-SVID over mutual TLS) and a person (OIDC bearer token) on one caller: both must be proven, and
// the identification ends when the first of the two does.
func TestADeviceSVIDAndAPersonsTokenAreBothRequired(t *testing.T) {
	d := spiffetest.NewDomain(t, "example.org")
	is := newIssuer(t)
	m := NewMatcher(spiffeCfg(t, d, config.Caller{
		Name:   "staff-on-managed-device",
		Spiffe: &config.SpiffeMatch{IDPrefix: []string{"spiffe://example.org/device/"}},
		JWT:    &config.JWTMatch{Issuer: is.srv.URL, Audience: "gw", Subject: []string{"alice"}},
	}), nil)
	person := func(sub string, life time.Duration) string {
		return is.token(t, is.key, map[string]any{"sub": sub, "aud": "gw", "exp": time.Now().Add(life).Unix()})
	}
	ask := func(cert *x509.Certificate, tok string) []Result {
		h := map[string]string{}
		if tok != "" {
			h["Authorization"] = "Bearer " + tok
		}
		r := req("1.1.1.1:1", h)
		if cert != nil {
			r.TLS = tlsState(cert, true)
		}
		return m.Identify(r, "", CCP)
	}
	laptop, _ := d.SVID(t, "/device/laptop-1")
	server, _ := d.SVID(t, "/server/db-1")
	rogue, _ := spiffetest.NewDomain(t, "example.org").SVID(t, "/device/laptop-1")

	for name, got := range map[string][]Result{
		"the person alone":            ask(nil, person("alice", time.Hour)),
		"the device alone":            ask(laptop, ""),
		"another person":              ask(laptop, person("mallory", time.Hour)),
		"an SVID that is no device":   ask(server, person("alice", time.Hour)),
		"a device from another CA":    ask(rogue, person("alice", time.Hour)),
		"a device SVID as the bearer": ask(nil, d.JWT(t, "/device/laptop-1", []string{"gw"}, time.Hour)),
	} {
		if len(got) != 0 {
			t.Errorf("%s was enough: %+v", name, got)
		}
	}
	lacks := func(cert *x509.Certificate, tok string, allowed ...string) bool {
		r := req("1.1.1.1:1", map[string]string{"Authorization": "Bearer " + tok})
		if cert != nil {
			r.TLS = tlsState(cert, true)
		}
		return m.LacksOnlySpiffeID(r, allowed, CCP)
	}
	const caller = "staff-on-managed-device"
	if alice := person("alice", time.Hour); !lacks(nil, alice, caller) || !lacks(rogue, alice, caller) {
		t.Error("a signed-in person without a proven device should be recognised as such")
	} else if lacks(laptop, alice, caller) || lacks(nil, alice, "someone-else") || lacks(nil, person("mallory", time.Hour), caller) || lacks(nil, "junk", caller) {
		t.Error("only a good token for an allowed caller with a missing device counts")
	}
	for name, life := range map[string]time.Duration{"token ends first": time.Minute, "SVID ends first": 240 * time.Hour} {
		got := ask(laptop, person("alice", life))
		if len(got) != 1 || got[0].Actor.Subject != "alice" || got[0].Actor.SpiffeID != "spiffe://example.org/device/laptop-1" {
			t.Fatalf("%s: both proofs should match: %+v", name, got)
		}
		want := time.Now().Add(life)
		if laptop.NotAfter.Before(want) {
			want = laptop.NotAfter
		}
		if diff := got[0].Until.Sub(want).Abs(); diff > 5*time.Second {
			t.Errorf("%s: good until %s, want %s", name, got[0].Until, want)
		}
	}
}
