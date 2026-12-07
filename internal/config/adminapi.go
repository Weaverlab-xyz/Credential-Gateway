package config

import (
	"fmt"
	"net/url"
	"strings"
)

// AdminAPIConfig lets automation call the management API with OAuth 2.0 access tokens. The gateway
// is a resource server: it verifies signed JWT access tokens from your authorization server and
// lets a token do what its scopes allow. It never stores a client secret.
type AdminAPIConfig struct {
	Issuer   string `yaml:"issuer"`   // the authorization server; must equal the token's iss
	Audience string `yaml:"audience"` // the value tokens for this API carry in aud
	// Where the issuer's signing keys come from. Default: its OIDC discovery document.
	JWKSURL  string `yaml:"jwks_url,omitempty"`
	JWKSFile string `yaml:"jwks_file,omitempty"`
	CAFile   string `yaml:"ca_file,omitempty"` // CA that signed the issuer's TLS certificate

	// Scope names. Defaults: ccgateway.read, ccgateway.write, ccgateway.approve. A token with
	// write may also read; approve is separate (approving is its own power).
	ScopeRead    string `yaml:"scope_read,omitempty"`
	ScopeWrite   string `yaml:"scope_write,omitempty"`
	ScopeApprove string `yaml:"scope_approve,omitempty"`
	// ScopeRoles (default ccgateway.roles) is what an access token needs to call the Entitle adapter
	// (admin.entitle.oauth). It carries no other power.
	ScopeRoles string `yaml:"scope_roles,omitempty"`

	// Used only to fill in the Swagger UI's Authorize dialog. Default: the issuer's discovery
	// document. SwaggerClientID is a PUBLIC client id (no secret) registered for the PKCE flow.
	AuthorizationURL string `yaml:"authorization_url,omitempty"`
	TokenURL         string `yaml:"token_url,omitempty"`
	SwaggerClientID  string `yaml:"swagger_client_id,omitempty"`
}

// Enabled reports whether OAuth access to the API is configured.
func (a AdminAPIConfig) Enabled() bool { return a.Issuer != "" }

// Scopes returns the configured scope names with defaults applied.
func (a AdminAPIConfig) Scopes() (read, write, approve string) {
	pick := func(v, def string) string {
		if v != "" {
			return v
		}
		return def
	}
	return pick(a.ScopeRead, "ccgateway.read"), pick(a.ScopeWrite, "ccgateway.write"), pick(a.ScopeApprove, "ccgateway.approve")
}

// ScopeRolesName is the scope for the Entitle adapter, with its default.
func (a AdminAPIConfig) ScopeRolesName() string {
	if a.ScopeRoles != "" {
		return a.ScopeRoles
	}
	return "ccgateway.roles"
}

func (a AdminAPIConfig) validate() error {
	if !a.Enabled() {
		if a.Audience != "" || a.JWKSURL != "" || a.JWKSFile != "" || a.CAFile != "" || a.ScopeRead != "" || a.ScopeWrite != "" || a.ScopeApprove != "" || a.ScopeRoles != "" {
			return fmt.Errorf("admin.api has settings but no issuer")
		}
		return nil
	}
	if a.Audience == "" {
		return fmt.Errorf("admin.api needs issuer and audience: tokens meant for another API must not be accepted")
	}
	check := func(name, raw string) error {
		u, err := url.Parse(raw)
		if err != nil || u.Host == "" || !httpsOrLoopback(u) {
			return fmt.Errorf("admin.api.%s must be an https URL", name)
		}
		return nil
	}
	if err := check("issuer", a.Issuer); err != nil {
		return err
	}
	if a.JWKSURL != "" && a.JWKSFile != "" {
		return fmt.Errorf("admin.api: use jwks_url or jwks_file, not both")
	}
	for name, v := range map[string]string{"jwks_url": a.JWKSURL, "authorization_url": a.AuthorizationURL, "token_url": a.TokenURL} {
		if v != "" {
			if err := check(name, v); err != nil {
				return err
			}
		}
	}
	r, w, ap := a.Scopes()
	roles := a.ScopeRolesName()
	for _, s := range []string{r, w, ap, roles} {
		if strings.ContainsAny(s, " \t\r\n\"") {
			return fmt.Errorf("admin.api: scope names must not contain spaces or quotes")
		}
	}
	if r == w || r == ap || w == ap || roles == r || roles == w || roles == ap {
		return fmt.Errorf("admin.api: the read, write, approve and roles scopes must be different")
	}
	return nil
}

// JWT returns the token-verification settings for this API.
func (a AdminAPIConfig) JWT() JWTMatch {
	return JWTMatch{Issuer: a.Issuer, Audience: a.Audience, JWKSURL: a.JWKSURL, JWKSFile: a.JWKSFile, CAFile: a.CAFile}
}
