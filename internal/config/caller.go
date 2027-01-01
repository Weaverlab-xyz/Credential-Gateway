package config

import (
	"fmt"
	"net"
	"net/url"
	"regexp"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

var envName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,127}$`)

var validHeaderName = regexp.MustCompile("^[!#$%&'*+.^_`|~0-9A-Za-z-]+$")

// Caller identifies an application. A request matches only when EVERY identifier set on the
// caller matches (AND), so a weak identifier such as an AppID (a label) can be hardened by adding
// a network range, a client certificate, or a token.
type Caller struct {
	Name   string   `yaml:"name"`
	CertCN string   `yaml:"cert_cn,omitempty"`
	AppID  string   `yaml:"app_id,omitempty"`
	CIDRs  []string `yaml:"cidrs,omitempty"`

	// Client certificate identity (needs mutual TLS on the CCP endpoint). Any entry of a list
	// may match; separate fields all have to.
	CertDNS       []string `yaml:"cert_dns,omitempty"`        // a DNS name in the certificate's SAN
	CertURI       []string `yaml:"cert_uri,omitempty"`        // a URI in the SAN, e.g. a SPIFFE ID
	CertURIPrefix []string `yaml:"cert_uri_prefix,omitempty"` // a URI prefix ending in "/", e.g. spiffe://example.org/ns/billing/

	// A shared secret the application sends as a Bearer token (CCP: Authorization header; proxy:
	// Proxy-Authorization, Bearer or Basic password). Referenced by env var or file, never stored
	// here. A file may hold several tokens, one per line, so a secret can be rotated without downtime.
	TokenEnv  string `yaml:"token_env,omitempty"`
	TokenFile string `yaml:"token_file,omitempty"`

	// JWT accepts a signed identity token from an OIDC issuer: a Kubernetes service-account token,
	// a cloud VM or container identity token, a CI job token, a SPIFFE JWT-SVID.
	JWT *JWTMatch `yaml:"jwt,omitempty"`

	// Spiffe matches a workload by SPIFFE ID, from an X.509-SVID (client certificate) or a JWT-SVID (bearer
	// token) verified against a trust domain listed in the spiffe section.
	Spiffe *SpiffeMatch `yaml:"spiffe,omitempty"`

	// AuditClaims names verified identity-token claims to record in the audit log with each request
	// (for example azp, an agent id, a run id). Only claims listed here are logged.
	AuditClaims []string `yaml:"audit_claims,omitempty"`

	// Disabled suspends the caller: it stops matching at once (the kill switch). NotBefore and
	// Expires (RFC 3339, e.g. 2026-12-31T17:00:00Z) time-box the caller: access starts and ends by
	// itself, so a grant given to an agent for a job cannot outlive the job.
	Disabled  bool   `yaml:"disabled,omitempty"`
	NotBefore string `yaml:"not_before,omitempty"`
	Expires   string `yaml:"expires,omitempty"`

	nets      []*net.IPNet
	notBefore time.Time
	expires   time.Time
}

func (c *Caller) Nets() []*net.IPNet { return c.nets }

// Inactive says why the caller cannot be used right now ("", when it can): disabled, not yet
// valid, or expired.
func (c *Caller) Inactive(now time.Time) string {
	switch {
	case c.Disabled:
		return "disabled"
	case !c.notBefore.IsZero() && now.Before(c.notBefore):
		return "not valid yet"
	case !c.expires.IsZero() && !now.Before(c.expires):
		return "expired"
	}
	return ""
}

// ExpiresAt is when the caller's time box ends (zero when it has none).
func (c *Caller) ExpiresAt() time.Time { return c.expires }

// JWTMatch describes the identity tokens a caller may present.
type JWTMatch struct {
	Issuer   string `yaml:"issuer"`   // must equal the token's iss
	Audience string `yaml:"audience"` // must be in the token's aud: the value the workload asked for
	// Where the issuer's signing keys come from. Default: the issuer's OIDC discovery document.
	JWKSURL  string `yaml:"jwks_url,omitempty"`  // fetch the key set from here instead
	JWKSFile string `yaml:"jwks_file,omitempty"` // or read it from a file (private clusters)
	CAFile   string `yaml:"ca_file,omitempty"`   // CA that signed the issuer's TLS certificate
	// Algs are the signing algorithms accepted for this issuer. Default: RS256, RS384, RS512, ES256,
	// ES384, PS256. Narrow it to what the issuer really uses, or add ES512, PS384, PS512 or EdDSA.
	Algs []string `yaml:"algs,omitempty"`

	// At least one of these is required, otherwise every token the issuer signs would match.
	Subject       []string `yaml:"subject,omitempty"`        // exact sub
	SubjectPrefix []string `yaml:"subject_prefix,omitempty"` // sub prefix
	// Claims are other claims the token must carry: every listed claim must match. A value is one string or a
	// list (any of). A string claim matches when equal; an array claim (groups, roles) when it contains the
	// value; the scope claims scope and scp also match one item of a space-separated list.
	Claims map[string]ClaimValues `yaml:"claims,omitempty"`
}

// ClaimValues is one wanted claim value or several (any of). In YAML it is a string or a list of strings.
type ClaimValues []string

// UnmarshalYAML accepts a scalar or a list.
func (c *ClaimValues) UnmarshalYAML(n *yaml.Node) error {
	switch n.Kind {
	case yaml.ScalarNode:
		*c = ClaimValues{n.Value}
		return nil
	case yaml.SequenceNode:
		var l []string
		if err := n.Decode(&l); err != nil {
			return err
		}
		*c = l
		return nil
	}
	return fmt.Errorf("a claim value must be a string or a list of strings")
}

// MarshalYAML writes a single value as a scalar, so a configuration round-trips unchanged.
func (c ClaimValues) MarshalYAML() (any, error) {
	if len(c) == 1 {
		return c[0], nil
	}
	return []string(c), nil
}

// maxClaimValues bounds how many alternatives one claim may list.
const maxClaimValues = 64

// parseNetOrIP accepts "10.0.0.0/8" or a single address.
func parseNetOrIP(s string) (*net.IPNet, error) {
	if _, n, err := net.ParseCIDR(s); err == nil {
		return n, nil
	}
	ip := net.ParseIP(s)
	if ip == nil {
		return nil, fmt.Errorf("%q is not an address or CIDR", s)
	}
	bits := 128
	if ip4 := ip.To4(); ip4 != nil {
		ip, bits = ip4, 32
	}
	return &net.IPNet{IP: ip, Mask: net.CIDRMask(bits, bits)}, nil
}

func (c *Caller) validate() error {
	hasCert := c.CertCN != "" || len(c.CertDNS) > 0 || len(c.CertURI) > 0 || len(c.CertURIPrefix) > 0 || c.Spiffe != nil
	if !hasCert && c.AppID == "" && len(c.CIDRs) == 0 && c.TokenEnv == "" && c.TokenFile == "" && c.JWT == nil {
		return fmt.Errorf("caller %q needs at least one identifier: cidrs, cert_cn / cert_dns / cert_uri / cert_uri_prefix, token_env / token_file, jwt, or app_id", c.Name)
	}
	for _, p := range c.CertURIPrefix {
		if !strings.HasSuffix(p, "/") || !strings.Contains(p, "://") {
			return fmt.Errorf("caller %q: cert_uri_prefix %q must be a URI ending in a slash (so spiffe://x/ns/a/ cannot match spiffe://x/ns/ab)", c.Name, p)
		}
	}
	if c.TokenEnv != "" && !envName.MatchString(c.TokenEnv) {
		return fmt.Errorf("caller %q: token_env must be the NAME of an environment variable (like BILLING_TOKEN), never the token itself. Generate a token with: ccgateway gen-token", c.Name)
	}
	if c.TokenEnv != "" && c.TokenFile != "" {
		return fmt.Errorf("caller %q: use token_env or token_file, not both", c.Name)
	}
	for _, t := range []struct {
		name, val string
		dst       *time.Time
	}{{"not_before", c.NotBefore, &c.notBefore}, {"expires", c.Expires, &c.expires}} {
		*t.dst = time.Time{}
		if t.val == "" {
			continue
		}
		v, err := time.Parse(time.RFC3339, t.val)
		if err != nil {
			return fmt.Errorf("caller %q: %s must be an RFC 3339 time like 2026-12-31T17:00:00Z", c.Name, t.name)
		}
		*t.dst = v
	}
	if !c.notBefore.IsZero() && !c.expires.IsZero() && !c.expires.After(c.notBefore) {
		return fmt.Errorf("caller %q: expires must be after not_before", c.Name)
	}
	if len(c.AuditClaims) > 0 && c.JWT == nil {
		return fmt.Errorf("caller %q: audit_claims needs jwt: claims come from a verified identity token", c.Name)
	}
	if c.JWT != nil {
		return c.JWT.validate(c.Name)
	}
	return nil
}

func isLoopbackHost(h string) bool { return h == "localhost" || h == "127.0.0.1" || h == "::1" }

// httpsOrLoopback reports whether u is https, or http to the local machine (for tests and labs).
func httpsOrLoopback(u *url.URL) bool {
	return u.Scheme == "https" || (u.Scheme == "http" && isLoopbackHost(u.Hostname()))
}

// DefaultJWTAlgs are the signing algorithms accepted when a caller's jwt.algs is empty.
var DefaultJWTAlgs = []string{"RS256", "RS384", "RS512", "ES256", "ES384", "PS256"}

// supportedJWTAlgs are the algorithms the gateway's JOSE library can verify.
var supportedJWTAlgs = map[string]bool{"RS256": true, "RS384": true, "RS512": true, "ES256": true, "ES384": true,
	"ES512": true, "PS256": true, "PS384": true, "PS512": true, "EdDSA": true}

// AlgList is the algorithms to accept: jwt.algs, or the defaults.
func (j *JWTMatch) AlgList() []string {
	if len(j.Algs) > 0 {
		return j.Algs
	}
	return DefaultJWTAlgs
}

func (j *JWTMatch) validate(caller string) error {
	for _, a := range j.Algs {
		if !supportedJWTAlgs[a] {
			return fmt.Errorf("caller %q: jwt.algs: %q is not a supported algorithm (RS256/384/512, ES256/384/512, PS256/384/512, EdDSA; \"none\" and HMAC are never accepted)", caller, a)
		}
	}
	if j.Issuer == "" || j.Audience == "" {
		return fmt.Errorf("caller %q: jwt needs issuer and audience", caller)
	}
	u, err := url.Parse(j.Issuer)
	if err != nil || u.Host == "" {
		return fmt.Errorf("caller %q: jwt.issuer is not a valid URL", caller)
	}
	if !httpsOrLoopback(u) {
		return fmt.Errorf("caller %q: jwt.issuer must be https", caller)
	}
	if j.JWKSURL != "" && j.JWKSFile != "" {
		return fmt.Errorf("caller %q: use jwt.jwks_url or jwt.jwks_file, not both", caller)
	}
	if j.JWKSURL != "" {
		ju, err := url.Parse(j.JWKSURL)
		if err != nil || ju.Host == "" || !httpsOrLoopback(ju) {
			return fmt.Errorf("caller %q: jwt.jwks_url must be https", caller)
		}
	}
	for k, vals := range j.Claims {
		if len(vals) == 0 || len(vals) > maxClaimValues {
			return fmt.Errorf("caller %q: jwt.claims.%s needs between 1 and %d values", caller, k, maxClaimValues)
		}
		for _, v := range vals {
			if v == "" {
				return fmt.Errorf("caller %q: jwt.claims.%s must not contain an empty value", caller, k)
			}
		}
	}
	if len(j.Subject) == 0 && len(j.SubjectPrefix) == 0 && len(j.Claims) == 0 {
		return fmt.Errorf("caller %q: jwt needs subject, subject_prefix or claims: otherwise every token from this issuer would be accepted", caller)
	}
	return nil
}
