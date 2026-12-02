package identity

import (
	"strings"
	"testing"

	"github.com/Weaverlab-xyz/Credential-Gateway/internal/config"
)

func delegated(sub string, act map[string]any) map[string]any {
	c := map[string]any{"sub": sub}
	if act != nil {
		c["act"] = act
	}
	return c
}

func identify(t *testing.T, m *Matcher, tok string) []Result {
	t.Helper()
	return m.Identify(req("1.1.1.1:1", map[string]string{"Authorization": "Bearer " + tok}), "", CCP)
}

func TestADelegationTokenNamesBothTheAgentAndTheGatewayThatSpeaksForIt(t *testing.T) {
	is := newIssuer(t)
	j := &config.JWTMatch{Issuer: is.srv.URL, Audience: "ccgateway",
		SubjectPrefix: []string{"agent:"}, ActSubject: []string{"mcp-gateway-1"}}
	m := NewMatcher(cfgOf(t, nil, config.Caller{Name: "agents-via-mcp", JWT: j}), nil)

	tok := is.token(t, is.key, delegated("agent:planner-3", map[string]any{"sub": "mcp-gateway-1"}))
	rs := identify(t, m, tok)
	if len(rs) != 1 {
		t.Fatal("the gateway acting for an agent should match")
	}
	a := rs[0].Actor
	if a.Subject != "agent:planner-3" || len(a.ActedBy) != 1 || a.ActedBy[0] != "mcp-gateway-1" {
		t.Fatalf("the verified actor is the agent, acted for by the gateway: %+v", a)
	}

	// another agent through the same gateway is a different actor, so a per-actor limit or an
	// approval is not shared between them
	rs2 := identify(t, m, is.token(t, is.key, delegated("agent:planner-4", map[string]any{"sub": "mcp-gateway-1"})))
	if len(rs2) != 1 || rs2[0].Actor.Subject == a.Subject {
		t.Fatalf("each delegated agent is its own actor: %+v", rs2)
	}
}

func TestOnlyTheExpectedPartyMaySpeakForTheAgents(t *testing.T) {
	is := newIssuer(t)
	j := &config.JWTMatch{Issuer: is.srv.URL, Audience: "ccgateway", ActSubject: []string{"mcp-gateway-1"}, SubjectPrefix: []string{"agent:"}}
	m := NewMatcher(cfgOf(t, nil, config.Caller{Name: "c", JWT: j}), nil)
	for name, claims := range map[string]map[string]any{
		"another gateway":           delegated("agent:x", map[string]any{"sub": "mcp-gateway-2"}),
		"no act claim at all":       delegated("agent:x", nil),
		"an empty act":              delegated("agent:x", map[string]any{}),
		"the agent is not an agent": delegated("user:alice", map[string]any{"sub": "mcp-gateway-1"}),
	} {
		if rs := identify(t, m, is.token(t, is.key, claims)); len(rs) != 0 {
			t.Fatalf("%s must not match: %+v", name, rs)
		}
	}
}

func TestActSubjectPrefixAndNestedChains(t *testing.T) {
	is := newIssuer(t)
	nested := delegated("agent:x", map[string]any{"sub": "mcp-gateway-1", "act": map[string]any{"sub": "orchestrator-9"}})

	// the outermost actor is the one that presented the token: that is what the rule matches
	m := NewMatcher(cfgOf(t, nil, config.Caller{Name: "c", JWT: &config.JWTMatch{Issuer: is.srv.URL, Audience: "ccgateway", ActSubjectPrefix: []string{"mcp-gateway-"}}}), nil)
	rs := identify(t, m, is.token(t, is.key, nested))
	if len(rs) != 1 || strings.Join(rs[0].Actor.ActedBy, ",") != "mcp-gateway-1,orchestrator-9" {
		t.Fatalf("the whole chain is recorded, outermost first: %+v", rs)
	}
	inner := NewMatcher(cfgOf(t, nil, config.Caller{Name: "c", JWT: &config.JWTMatch{Issuer: is.srv.URL, Audience: "ccgateway", ActSubject: []string{"orchestrator-9"}}}), nil)
	if rs := identify(t, inner, is.token(t, is.key, nested)); len(rs) != 0 {
		t.Fatal("a party deeper in the chain did not present the token, so it cannot satisfy the rule")
	}
}

func TestAnActClaimIsRecordedEvenWhenTheCallerDoesNotRequireOne(t *testing.T) {
	is := newIssuer(t)
	m := NewMatcher(cfgOf(t, nil, config.Caller{Name: "c", JWT: &config.JWTMatch{Issuer: is.srv.URL, Audience: "ccgateway", SubjectPrefix: []string{"agent:"}}}), nil)
	rs := identify(t, m, is.token(t, is.key, delegated("agent:x", map[string]any{"sub": "some-gateway"})))
	if len(rs) != 1 || len(rs[0].Actor.ActedBy) != 1 {
		t.Fatalf("the audit log should still say who acted: %+v", rs)
	}
}

func TestActChainIsBoundedAndIgnoresMalformedClaims(t *testing.T) {
	deep := map[string]any{"sub": "a0"}
	cur := deep
	for i := 1; i < 20; i++ {
		next := map[string]any{"sub": "a" + string(rune('0'+i%10))}
		cur["act"] = next
		cur = next
	}
	if got := ActChain(map[string]any{"act": deep}); len(got) != maxActDepth {
		t.Fatalf("a chain is read to a fixed depth, got %d", len(got))
	}
	for name, claims := range map[string]map[string]any{
		"no act":            {},
		"act not an object": {"act": "gateway"},
		"act without sub":   {"act": map[string]any{"foo": "bar"}},
		"sub not a string":  {"act": map[string]any{"sub": 7}},
	} {
		if got := ActChain(claims); len(got) != 0 {
			t.Fatalf("%s: %v", name, got)
		}
	}
}

func TestDelegationRulesAreValidRulesOnTheirOwn(t *testing.T) {
	j := func(m config.JWTMatch) error {
		m.Issuer, m.Audience = "https://oidc.example", "gw"
		c := config.Config{Callers: []config.Caller{{Name: "a", JWT: &m}}}
		return c.Validate()
	}
	if err := j(config.JWTMatch{ActSubject: []string{"mcp-gateway-1"}}); err != nil {
		t.Fatalf("act_subject alone is a valid rule: %v", err)
	}
	if err := j(config.JWTMatch{ActSubjectPrefix: []string{""}}); err == nil {
		t.Fatal("an empty act_subject_prefix would match everything")
	}
	if err := j(config.JWTMatch{}); err == nil {
		t.Fatal("no rule at all must still be refused")
	}
}
