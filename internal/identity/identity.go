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
	"strings"

	"github.com/Weaverlab-xyz/Credential-Gateway/internal/config"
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
	log      func(format string, args ...any)
}

// NewMatcher builds the matcher for a validated config.
func NewMatcher(cfg *config.Config, logf func(format string, args ...any)) *Matcher {
	if logf == nil {
		logf = func(string, ...any) {}
	}
	m := &Matcher{callers: cfg.Callers, trusted: cfg.TrustedNets(), verifier: map[string]*jwtVerifier{}, log: logf}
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

// WithMatched remembers who a connection was identified as, so requests carried inside a CONNECT
// tunnel keep the identity established when the tunnel was opened (clients do not repeat their
// proxy credentials inside it).
func WithMatched(ctx context.Context, matched []string) context.Context {
	return context.WithValue(ctx, ctxKey{}, matched)
}

// Remembered returns the identity stored by WithMatched.
func Remembered(ctx context.Context) ([]string, bool) {
	v, ok := ctx.Value(ctxKey{}).([]string)
	return v, ok
}

// presented is everything a request offers to identify itself, computed once.
type presented struct {
	ip      net.IP
	cert    *x509.Certificate
	token   string
	jwtDone map[string]*jwtResult
}

// Match returns the names of all callers whose configured identifiers all match. appID comes from
// the CCP query string (empty for the proxy).
func (m *Matcher) Match(r *http.Request, appID string, kind Kind) []string {
	p := &presented{ip: m.ClientIP(r), token: bearer(r, kind), jwtDone: map[string]*jwtResult{}}
	if r.TLS != nil && len(r.TLS.VerifiedChains) > 0 && len(r.TLS.PeerCertificates) > 0 {
		p.cert = r.TLS.PeerCertificates[0]
	}
	var out []string
	for i := range m.callers {
		if m.matches(&m.callers[i], p, appID) {
			out = append(out, m.callers[i].Name)
		}
	}
	return out
}

func (m *Matcher) matches(c *config.Caller, p *presented, appID string) bool {
	if c.AppID != "" && appID != c.AppID {
		return false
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
			return false
		}
	}
	if !certMatches(c, p.cert) {
		return false
	}
	if c.TokenEnv != "" || c.TokenFile != "" {
		if !tokenMatches(c, p.token) {
			return false
		}
	}
	if c.JWT != nil {
		if !m.jwtMatches(c.JWT, p) {
			return false
		}
	}
	return true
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
