package identity

import (
	"crypto/x509"
	"net/url"
	"strings"
	"testing"

	"github.com/Weaverlab-xyz/Credential-Gateway/internal/config"
)

func TestActorIsTheVerifiedWorkloadBehindTheCaller(t *testing.T) {
	is := newIssuer(t)
	j := &config.JWTMatch{Issuer: is.srv.URL, Audience: "ccgateway", SubjectPrefix: []string{"system:serviceaccount:agents:"}}
	m := NewMatcher(cfgOf(t, nil, config.Caller{Name: "agents", JWT: j, AuditClaims: []string{"namespace", "run_id", "not_there"}}), nil)

	tok := is.token(t, is.key, map[string]any{"sub": "system:serviceaccount:agents:planner", "run_id": "run-77", "secret_claim": "must-not-be-logged"})
	rs := m.Identify(req("1.1.1.1:1", map[string]string{"Authorization": "Bearer " + tok}), "", CCP)
	if len(rs) != 1 {
		t.Fatalf("matched: %+v", rs)
	}
	a := rs[0].Actor
	if a.Subject != "system:serviceaccount:agents:planner" || a.Issuer != is.srv.URL {
		t.Fatalf("actor: %+v", a)
	}
	if len(a.Via) != 1 || a.Via[0] != "jwt" {
		t.Fatalf("via: %v", a.Via)
	}
	if a.Claims["run_id"] != "run-77" || a.Claims["namespace"] != "billing" {
		t.Fatalf("listed claims should be recorded: %v", a.Claims)
	}
	if _, leaked := a.Claims["secret_claim"]; leaked || len(a.Claims) != 2 {
		t.Fatalf("only the claims listed in audit_claims may be recorded: %v", a.Claims)
	}
}

func TestActorFromACertificateAndTheMethodsThatMatched(t *testing.T) {
	t.Setenv("T_ACTOR", goodToken)
	m := NewMatcher(cfgOf(t, nil, config.Caller{Name: "svc", CIDRs: []string{"10.0.0.0/8"}, TokenEnv: "T_ACTOR", CertURIPrefix: []string{"spiffe://example.org/ns/a/"}}), nil)
	r := req("10.1.1.1:1", map[string]string{"Authorization": "Bearer " + goodToken})
	r.TLS = tlsState(&x509.Certificate{URIs: []*url.URL{mustURL("spiffe://example.org/ns/a/sa/b")}}, true)
	rs := m.Identify(r, "", CCP)
	if len(rs) != 1 {
		t.Fatal("should match")
	}
	a := rs[0].Actor
	if a.Subject != "spiffe://example.org/ns/a/sa/b" || strings.Join(a.Via, ",") != "cidr,cert,token" {
		t.Fatalf("actor: %+v", a)
	}
}

func TestAssertedHeadersAreCleanedAndLabelled(t *testing.T) {
	r := req("1.1.1.1:1", map[string]string{"X-Agent-Id": "  planner-3  ", "X-Task-Id": strings.Repeat("t", 500), "X-Other": "ignored"})
	r.Header.Set("X-Run-Id", "abc\x01def")
	got := Asserted(r, []string{"x-agent-id", "X-Task-Id", "X-Run-Id", "X-Missing"})
	if got["X-Agent-Id"] != "planner-3" || len(got["X-Task-Id"]) != maxClaimLen || got["X-Run-Id"] != "abcdef" {
		t.Fatalf("asserted: %v", got)
	}
	if _, ok := got["X-Other"]; ok || len(got) != 3 {
		t.Fatalf("only the configured headers are recorded: %v", got)
	}
	if Asserted(r, nil) != nil {
		t.Fatal("nothing configured, nothing recorded")
	}
}
