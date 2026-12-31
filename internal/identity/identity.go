// Package identity maps an incoming request to configured callers.
//
// A caller matches only when every identifier configured on it matches (AND). The identifiers:
//
//	cidrs                       the client's network address
//	cert_cn / cert_dns /        the verified TLS client certificate (CCP endpoint with client_ca)
//	cert_uri / cert_uri_prefix
//	token_env / token_file      a shared secret sent as a Bearer token
//	jwt                         a signed identity token (Kubernetes, cloud, CI, SPIFFE)
//	app_id                      a label sent by the application; never enough on its own
//
// The client address is the TCP peer, unless the peer is a configured trusted proxy: then the
// address comes from the PROXY protocol (already applied to the connection by the listener) or the
// X-Forwarded-For header. From any other peer those are ignored, because a client can forge them.
package identity

import (
	"context"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"net"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/Weaverlab-xyz/Credential-Gateway/internal/config"
	"github.com/Weaverlab-xyz/Credential-Gateway/internal/spiffe"
)

// Kind says which endpoint a request arrived on; it decides where a presented token is read from.
type Kind int

const (
	CCP   Kind = iota // token in the Authorization header
	Proxy             // token in the Proxy-Authorization header
)

// minTokenLen is the shortest shared secret accepted: shorter ones are guessable.
const minTokenLen = 20

// Matcher resolves requests to caller names. Build one per configuration.
type Matcher struct {
	callers  []config.Caller
	trusted  []*net.IPNet
	verifier map[string]*jwtVerifier
	sp       *spiffe.Authority // nil unless the spiffe section is configured
	log      func(format string, args ...any)
	// Now is the clock for time-boxed callers; nil means time.Now (tests set it).
	Now func() time.Time
}

func (m *Matcher) now() time.Time {
	if m.Now != nil {
		return m.Now()
	}
	return time.Now()
}

// NewMatcher builds the matcher for a validated config.
func NewMatcher(cfg *config.Config, logf func(format string, args ...any)) *Matcher {
	if logf == nil {
		logf = func(string, ...any) {}
	}
	m := &Matcher{callers: cfg.Callers, trusted: cfg.TrustedNets(), verifier: map[string]*jwtVerifier{}, log: logf, sp: spiffe.Configure(cfg.Spiffe, logf)}
	for i := range m.callers {
		if j := m.callers[i].JWT; j != nil {
			k := verifierKey(j)
			if m.verifier[k] == nil {
				m.verifier[k] = newJWTVerifier(*j, logf)
			}
		}
	}
	return m
}

type ctxKey struct{}

// Actor says who a request is, as far as the gateway could verify: not just the caller's configured
// name but the workload behind it. It is written to the audit log so an action can be traced to a
// specific agent, pod or job.
type Actor struct {
	Subject string `json:"subject,omitempty"` // a verified token's sub, or a certificate's URI or common name
	Issuer  string `json:"issuer,omitempty"`  // the token issuer
	// SpiffeID is the verified SPIFFE ID. It is kept apart from Subject because a caller that also needs a token
	// has the token's subject there: Subject is then the person, SpiffeID the device they are on.
	SpiffeID string            `json:"spiffe_id,omitempty"`
	Via      []string          `json:"via,omitempty"`    // what was checked: cidr, cert, token, jwt, app_id
	Claims   map[string]string `json:"claims,omitempty"` // only the claims the caller lists in audit_claims

	// Expires is when the first of the credentials this identity rests on stops being valid (a token's exp, an
	// SVID's end). Zero when it has no end.
	Expires time.Time `json:"-"`
}

// Result is a caller that matched a request, with the actor behind it. Inactive is set when the
// caller matched but is suspended, not yet valid or expired: it is kept so the audit log can say
// why a request was refused, but it never grants access.
type Result struct {
	Name     string
	Actor    Actor
	Inactive string
	// Until is when this identification stops being good: the earlier of the caller's expiry and the
	// identity token's. Zero when neither ends. A long-lived connection (a CONNECT tunnel) must not outlive it.
	Until time.Time
}

// Names lists the names of the matched callers that are active.
func Names(rs []Result) []string {
	out := make([]string, 0, len(rs))
	for _, r := range rs {
		if r.Inactive == "" {
			out = append(out, r.Name)
		}
	}
	return out
}

// Pick returns the first active matched caller that is in the allowed list. An empty allowed list
// means nobody (default deny).
func Pick(matched []Result, allowed []string) (Result, bool) {
	for _, m := range matched {
		if m.Inactive != "" {
			continue
		}
		for _, a := range allowed {
			if m.Name == a {
				return m, true
			}
		}
	}
	return Result{}, false
}

// Blocked finds a caller that matched and is allowed here but is suspended or out of its time box.
// The gateway answers the client exactly as for any other refusal; this is for the audit log.
func Blocked(matched []Result, allowed []string) (name, why string, ok bool) {
	for _, m := range matched {
		if m.Inactive == "" {
			continue
		}
		for _, a := range allowed {
			if m.Name == a {
				return m.Name, m.Inactive, true
			}
		}
	}
	return "", "", false
}

// WithMatched remembers who a connection was identified as, so requests carried inside a CONNECT
// tunnel keep the identity established when the tunnel was opened (clients do not repeat their
// proxy credentials inside it).
func WithMatched(ctx context.Context, matched []Result) context.Context {
	return context.WithValue(ctx, ctxKey{}, matched)
}

// Remembered returns the identity stored by WithMatched.
func Remembered(ctx context.Context) ([]Result, bool) {
	v, ok := ctx.Value(ctxKey{}).([]Result)
	return v, ok
}

// presented is everything a request offers to identify itself, computed once.
type presented struct {
	ip      net.IP
	cert    *x509.Certificate
	token   string
	jwtDone map[string]*jwtResult
	chain   []*x509.Certificate // the client's certificate chain, if it sent one
	sp      *spiffeIdentity     // the verified SPIFFE identity, once looked for
}

// spiffeIdentity is a request's verified SPIFFE ID, from a client certificate or a JWT-SVID.
type spiffeIdentity struct {
	id  string
	via string
	exp time.Time
	ok  bool
}

// Match returns the names of all callers whose configured identifiers all match. appID comes from
// the CCP query string (empty for the proxy).
func (m *Matcher) Match(r *http.Request, appID string, kind Kind) []string {
	return Names(m.Identify(r, appID, kind))
}

// Identify is Match with the actor behind each matched caller.
func (m *Matcher) Identify(r *http.Request, appID string, kind Kind) []Result {
	p := m.present(r, kind)
	var out []Result
	for i := range m.callers {
		if actor, ok := m.matches(&m.callers[i], p, appID); ok {
			until := m.callers[i].ExpiresAt()
			if e := actor.Expires; !e.IsZero() && (until.IsZero() || e.Before(until)) {
				until = e
			}
			out = append(out, Result{Name: m.callers[i].Name, Actor: actor, Inactive: m.callers[i].Inactive(m.now()), Until: until})
		}
	}
	return out
}

// present collects what a request offers to identify itself.
func (m *Matcher) present(r *http.Request, kind Kind) *presented {
	p := &presented{ip: m.ClientIP(r), token: bearer(r, kind), jwtDone: map[string]*jwtResult{}}
	if r.TLS != nil && len(r.TLS.PeerCertificates) > 0 {
		p.chain = r.TLS.PeerCertificates
	}
	if r.TLS != nil && len(r.TLS.VerifiedChains) > 0 && len(r.TLS.PeerCertificates) > 0 {
		p.cert = r.TLS.PeerCertificates[0]
		if m.sp != nil && !m.sp.TrustedIfSpiffe(p.chain) {
			p.cert = nil // a SPIFFE ID in a configured trust domain counts only when that domain's bundle vouches for it
		}
	}
	return p
}

// LacksOnlySpiffeID reports whether the request's token satisfies one of the allowed callers and the only thing
// missing is that caller's SPIFFE ID: a person who is signed in, but on a device that did not prove itself.
// Signing in again would not help them, so they must not be told to.
func (m *Matcher) LacksOnlySpiffeID(r *http.Request, allowed []string, kind Kind) bool {
	var p *presented
	for _, c := range m.callers {
		if c.Spiffe == nil || c.JWT == nil || !slices.Contains(allowed, c.Name) {
			continue
		}
		if p == nil {
			p = m.present(r, kind)
		}
		if _, full := m.matches(&c, p, ""); full {
			continue
		}
		c.Spiffe = nil // c is a copy
		if _, ok := m.matches(&c, p, ""); ok {
			return true
		}
	}
	return false
}

const maxClaimLen = 128

func (m *Matcher) matches(c *config.Caller, p *presented, appID string) (Actor, bool) {
	var a Actor
	if c.AppID != "" {
		if appID != c.AppID {
			return a, false
		}
		a.Via = append(a.Via, "app_id")
	}
	if len(c.Nets()) > 0 {
		in := false
		for _, n := range c.Nets() {
			if p.ip != nil && n.Contains(p.ip) {
				in = true
				break
			}
		}
		if !in {
			return a, false
		}
		a.Via = append(a.Via, "cidr")
	}
	if !certMatches(c, p.cert) {
		return a, false
	}
	if p.cert != nil && (c.CertCN != "" || len(c.CertDNS) > 0 || len(c.CertURI) > 0 || len(c.CertURIPrefix) > 0) {
		a.Via = append(a.Via, "cert")
		switch {
		case len(p.cert.URIs) > 0:
			a.Subject = p.cert.URIs[0].String()
		case p.cert.Subject.CommonName != "":
			a.Subject = p.cert.Subject.CommonName
		}
	}
	if c.Spiffe != nil {
		sid := m.spiffeOf(p)
		if !sid.ok || !spiffeMatches(c.Spiffe, sid.id) {
			return a, false
		}
		a.Via = append(a.Via, sid.via)
		a.Subject, a.SpiffeID = sid.id, sid.id
		a.Expires = sid.exp
	}
	if c.TokenEnv != "" || c.TokenFile != "" {
		if !tokenMatches(c, p.token) {
			return a, false
		}
		a.Via = append(a.Via, "token")
	}
	if c.JWT != nil {
		res := m.jwtResultFor(c.JWT, p)
		if res == nil || !subjectAndClaimsMatch(c.JWT, res) {
			return a, false
		}
		a.Via = append(a.Via, "jwt")
		a.Subject, a.Issuer = res.sub, c.JWT.Issuer
		// With a SPIFFE identity as well (a device and a person), the identification ends when the first of them does.
		if a.Expires.IsZero() || (!res.exp.IsZero() && res.exp.Before(a.Expires)) {
			a.Expires = res.exp
		}
		for _, k := range c.AuditClaims {
			if v, ok := res.claims[k].(string); ok && v != "" {
				if a.Claims == nil {
					a.Claims = map[string]string{}
				}
				a.Claims[k] = clip(v, maxClaimLen)
			}
		}
	}
	return a, true
}

// spiffeOf finds the request's verified SPIFFE identity: the client certificate when it is an X.509-SVID the
// trust domain's bundle vouches for, otherwise a bearer JWT-SVID. Computed once per request.
func (m *Matcher) spiffeOf(p *presented) *spiffeIdentity {
	if p.sp != nil {
		return p.sp
	}
	p.sp = &spiffeIdentity{}
	if m.sp == nil {
		return p.sp
	}
	if len(p.chain) > 0 {
		if id, exp, err := m.sp.VerifyX509(p.chain); err == nil {
			p.sp = &spiffeIdentity{id: id.String(), via: "spiffe-x509", exp: exp, ok: true}
			return p.sp
		}
	}
	if strings.Count(p.token, ".") == 2 {
		if id, exp, err := m.sp.VerifyJWT(p.token); err == nil {
			p.sp = &spiffeIdentity{id: id.String(), via: "spiffe-jwt", exp: exp, ok: true}
		}
	}
	return p.sp
}

func spiffeMatches(r *config.SpiffeMatch, id string) bool {
	for _, want := range r.ID {
		if id == want {
			return true
		}
	}
	for _, pre := range r.IDPrefix {
		if strings.HasPrefix(id, pre) {
			return true
		}
	}
	return false
}

// Clean shortens s to n bytes and removes control characters, for text a client supplied that is
// about to be written to a log.
func Clean(s string, n int) string {
	return clip(strings.Map(func(c rune) rune {
		if c < 0x20 || c == 0x7f {
			return -1
		}
		return c
	}, s), n)
}

func clip(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

// Asserted collects the request headers an operator listed in audit_headers (for example an agent
// or task id). They are what the client SAYS, not what the gateway verified, so the audit log keeps
// them apart from the actor. Values are shortened and stripped of control characters.
func Asserted(r *http.Request, names []string) map[string]string {
	var out map[string]string
	for _, n := range names {
		v := strings.TrimSpace(r.Header.Get(n))
		if v == "" {
			continue
		}
		v = strings.Map(func(c rune) rune {
			if c < 0x20 || c == 0x7f {
				return -1
			}
			return c
		}, v)
		if out == nil {
			out = map[string]string{}
		}
		out[http.CanonicalHeaderKey(n)] = clip(v, maxClaimLen)
	}
	return out
}

func certMatches(c *config.Caller, cert *x509.Certificate) bool {
	if c.CertCN == "" && len(c.CertDNS) == 0 && len(c.CertURI) == 0 && len(c.CertURIPrefix) == 0 {
		return true
	}
	if cert == nil {
		return false
	}
	if c.CertCN != "" && cert.Subject.CommonName != c.CertCN {
		return false
	}
	if len(c.CertDNS) > 0 {
		ok := false
		for _, want := range c.CertDNS {
			for _, have := range cert.DNSNames {
				if strings.EqualFold(want, have) {
					ok = true
				}
			}
		}
		if !ok {
			return false
		}
	}
	if len(c.CertURI) > 0 {
		ok := false
		for _, want := range c.CertURI {
			for _, have := range cert.URIs {
				if have.String() == want {
					ok = true
				}
			}
		}
		if !ok {
			return false
		}
	}
	if len(c.CertURIPrefix) > 0 {
		ok := false
		for _, pre := range c.CertURIPrefix {
			for _, have := range cert.URIs {
				if strings.HasPrefix(have.String(), pre) {
					ok = true
				}
			}
		}
		if !ok {
			return false
		}
	}
	return true
}

// bearer extracts the credential a client presented for this endpoint.
func bearer(r *http.Request, kind Kind) string {
	if kind == Proxy {
		h := r.Header.Get("Proxy-Authorization")
		if t, ok := cutPrefixFold(h, "Bearer "); ok {
			return strings.TrimSpace(t)
		}
		if b, ok := cutPrefixFold(h, "Basic "); ok {
			raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(b))
			if err != nil {
				return ""
			}
			user, pass, found := strings.Cut(string(raw), ":")
			if found && pass != "" {
				return pass // curl -x http://any:TOKEN@gateway
			}
			return user // curl -x http://TOKEN@gateway
		}
		return ""
	}
	if t, ok := cutPrefixFold(r.Header.Get("Authorization"), "Bearer "); ok {
		return strings.TrimSpace(t)
	}
	return ""
}

func cutPrefixFold(s, prefix string) (string, bool) {
	if len(s) >= len(prefix) && strings.EqualFold(s[:len(prefix)], prefix) {
		return s[len(prefix):], true
	}
	return "", false
}

// tokenMatches compares the presented token with the caller's secret(s) in constant time. The
// secret is re-read on every request, so rotating the env var's file or Secret needs no reload.
func tokenMatches(c *config.Caller, presented string) bool {
	if len(presented) < minTokenLen {
		return false
	}
	ok := false
	for _, want := range loadTokens(c) {
		if len(want) >= minTokenLen && subtle.ConstantTimeCompare([]byte(want), []byte(presented)) == 1 {
			ok = true // keep looping: do not leak which entry matched through timing
		}
	}
	return ok
}

// Allowed reports whether any matched caller is in the allowed list. An empty allowed list means
// nobody (default deny).
func Allowed(matched, allowed []string) (string, bool) {
	for _, m := range matched {
		for _, a := range allowed {
			if m == a {
				return m, true
			}
		}
	}
	return "", false
}
