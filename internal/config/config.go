// Package config loads and validates the gateway configuration.
package config

import (
	"fmt"
	"net"
	"net/url"
	"os"

	"gopkg.in/yaml.v3"
)

type Config struct {
	CCP        CCPConfig        `yaml:"ccp"`
	Proxy      ProxyConfig      `yaml:"proxy"`
	Admin      AdminConfig      `yaml:"admin"`
	AuditFile  string           `yaml:"audit_file"`
	Connectors string           `yaml:"connectors_dir"`
	Providers  []ProviderConfig `yaml:"providers"`
	Callers    []Caller         `yaml:"callers"`
	Accounts   []CCPAccount     `yaml:"ccp_accounts"`
}

type CCPConfig struct {
	Listen   string `yaml:"listen"` // empty = disabled
	CertFile string `yaml:"tls_cert"`
	KeyFile  string `yaml:"tls_key"`
	ClientCA string `yaml:"client_ca"`     // enables mTLS (verify if given)
	Insecure bool   `yaml:"insecure_http"` // lab only: serve plain HTTP
}

// AdminConfig configures the web console. Until OIDC/SSO lands, admins sign
// in with a bootstrap token supplied by reference (never stored in config).
type AdminConfig struct {
	Listen    string `yaml:"listen"` // empty = disabled; default to loopback
	CertFile  string `yaml:"tls_cert"`
	KeyFile   string `yaml:"tls_key"`
	Insecure  bool   `yaml:"insecure_http"` // lab only
	TokenEnv  string `yaml:"token_env"`
	TokenFile string `yaml:"token_file"`
	// OIDC enables SSO (authorization code + PKCE, public client: no client secret).
	// The admin token above may stay configured as a break-glass fallback.
	OIDC OIDCConfig `yaml:"oidc"`
}

type OIDCConfig struct {
	Issuer      string   `yaml:"issuer"`       // https://login.example.com/...
	ClientID    string   `yaml:"client_id"`    // public client registered at the IdP
	RedirectURL string   `yaml:"redirect_url"` // https://gateway:9443/auth/callback
	Scopes      []string `yaml:"scopes"`       // openid is always added; default profile email
	// Admin authorization is default deny: at least one rule is required.
	GroupClaim           string   `yaml:"group_claim"` // e.g. groups
	AdminGroup           string   `yaml:"admin_group"`
	AllowedSubjects      []string `yaml:"allowed_subjects"` // immutable IdP user ids (the "sub" claim): preferred
	AllowedEmails        []string `yaml:"allowed_emails"`   // requires email_verified unless allow_unverified_email
	AllowUnverifiedEmail bool     `yaml:"allow_unverified_email"`
}

func (o OIDCConfig) Enabled() bool { return o.Issuer != "" }

type ProxyConfig struct {
	Listen string `yaml:"listen"` // empty = disabled
	// MITM enables HTTPS (CONNECT) interception for hosts that have a connector.
	// Both files are customer-supplied; clients must trust ca_cert.
	MITM MITMConfig `yaml:"mitm"`
}

type MITMConfig struct {
	CACert string `yaml:"ca_cert"`
	CAKey  string `yaml:"ca_key"`
}

func (m MITMConfig) Enabled() bool { return m.CACert != "" || m.CAKey != "" }

// ProviderConfig is one safe instance. Everything besides name/type/cache_ttl
// is passed to the provider factory unchanged.
type ProviderConfig struct {
	Name     string `yaml:"name"`
	Type     string `yaml:"type"`
	CacheTTL string `yaml:"cache_ttl,omitempty"`
	// Optional extras for the Safe default: background refresh and conditional revalidation.
	CacheRefreshAhead string         `yaml:"cache_refresh_ahead,omitempty"`
	CacheConditional  *bool          `yaml:"cache_conditional,omitempty"`
	Options           map[string]any `yaml:",inline"`
}

// Caller identifies an application. A request matches when ANY configured
// identifier matches (cert CN, AppID, or source CIDR).
type Caller struct {
	Name   string   `yaml:"name"`
	CertCN string   `yaml:"cert_cn,omitempty"`
	AppID  string   `yaml:"app_id,omitempty"`
	CIDRs  []string `yaml:"cidrs,omitempty"`

	nets []*net.IPNet
}

func (c *Caller) Nets() []*net.IPNet { return c.nets }

// CCPAccount maps a CCP-style (AppID, Safe, Object) query to a safe secret.
type CCPAccount struct {
	Safe     string            `yaml:"safe"`
	Object   string            `yaml:"object"`
	Provider string            `yaml:"provider"`
	Ref      map[string]string `yaml:"ref"`
	Callers  []string          `yaml:"callers"`
	// Cache overrides the Safe's default cache policy for this account.
	Cache CachePolicy `yaml:"cache,omitempty"`
}

func Load(path string) (*Config, error) {
	b, err := os.ReadFile(path) //nolint:gosec // operator-supplied config path
	if err != nil {
		return nil, err
	}
	var c Config
	if err := yaml.Unmarshal(b, &c); err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	return &c, c.Validate()
}

func (c *Config) Validate() error {
	names := map[string]bool{}
	for _, p := range c.Providers {
		if p.Name == "" || p.Type == "" {
			return fmt.Errorf("every provider needs name and type")
		}
		if names[p.Name] {
			return fmt.Errorf("duplicate provider name %q", p.Name)
		}
		if err := p.CachePolicy().Validate("safe " + p.Name); err != nil {
			return err
		}
		names[p.Name] = true
	}
	callers := map[string]bool{}
	for i := range c.Callers {
		cl := &c.Callers[i]
		if cl.Name == "" {
			return fmt.Errorf("every caller needs a name")
		}
		if cl.CertCN == "" && cl.AppID == "" && len(cl.CIDRs) == 0 {
			return fmt.Errorf("caller %q needs cert_cn, app_id or cidrs", cl.Name)
		}
		for _, s := range cl.CIDRs {
			_, n, err := net.ParseCIDR(s)
			if err != nil {
				return fmt.Errorf("caller %q: %w", cl.Name, err)
			}
			cl.nets = append(cl.nets, n)
		}
		callers[cl.Name] = true
	}
	for _, a := range c.Accounts {
		if err := a.Cache.Validate("ccp account " + a.Safe + "/" + a.Object); err != nil {
			return err
		}
		if !names[a.Provider] {
			return fmt.Errorf("ccp_accounts %s/%s: unknown provider %q", a.Safe, a.Object, a.Provider)
		}
		for _, n := range a.Callers {
			if !callers[n] {
				return fmt.Errorf("ccp_accounts %s/%s: unknown caller %q", a.Safe, a.Object, n)
			}
		}
	}
	if c.CCP.Listen != "" && !c.CCP.Insecure && (c.CCP.CertFile == "" || c.CCP.KeyFile == "") {
		return fmt.Errorf("ccp.listen requires tls_cert and tls_key (or insecure_http: true for lab use)")
	}
	if m := c.Proxy.MITM; m.Enabled() && (m.CACert == "" || m.CAKey == "") {
		return fmt.Errorf("proxy.mitm needs both ca_cert and ca_key")
	}
	if c.Admin.Listen != "" {
		if c.Admin.TokenEnv == "" && c.Admin.TokenFile == "" && !c.Admin.OIDC.Enabled() {
			return fmt.Errorf("admin.listen requires admin.token_env / admin.token_file and/or admin.oidc")
		}
		if err := c.Admin.OIDC.validate(c.Admin.Insecure); err != nil {
			return err
		}
		if !c.Admin.Insecure && (c.Admin.CertFile == "" || c.Admin.KeyFile == "") {
			return fmt.Errorf("admin.listen requires tls_cert and tls_key (or insecure_http: true for lab use)")
		}
	}
	return nil
}

// CallerByName finds a caller.
func (c *Config) CallerByName(n string) *Caller {
	for i := range c.Callers {
		if c.Callers[i].Name == n {
			return &c.Callers[i]
		}
	}
	return nil
}

func (o OIDCConfig) validate(insecure bool) error {
	if !o.Enabled() {
		return nil
	}
	if o.ClientID == "" || o.RedirectURL == "" {
		return fmt.Errorf("admin.oidc needs issuer, client_id and redirect_url")
	}
	for name, raw := range map[string]string{"issuer": o.Issuer, "redirect_url": o.RedirectURL} {
		u, err := url.Parse(raw)
		if err != nil || u.Host == "" {
			return fmt.Errorf("admin.oidc.%s is not a valid URL", name)
		}
		loopback := u.Hostname() == "localhost" || u.Hostname() == "127.0.0.1" || u.Hostname() == "::1"
		allowed := u.Scheme == "https" || (u.Scheme == "http" && (loopback || insecure))
		if !allowed {
			return fmt.Errorf("admin.oidc.%s must be https (http only for localhost or admin.insecure_http lab use)", name)
		}
	}
	if o.AdminGroup == "" && len(o.AllowedSubjects) == 0 && len(o.AllowedEmails) == 0 {
		return fmt.Errorf("admin.oidc needs admin_group, allowed_subjects or allowed_emails: refusing to let every SSO user administer the gateway")
	}
	if o.AdminGroup != "" && o.GroupClaim == "" {
		return fmt.Errorf("admin.oidc.admin_group requires group_claim")
	}
	return nil
}
