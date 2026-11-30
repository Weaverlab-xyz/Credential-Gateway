// Package config loads and validates the gateway configuration.
package config

import (
	"fmt"
	"net"
	"os"
	"time"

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
}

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
	Name     string         `yaml:"name"`
	Type     string         `yaml:"type"`
	CacheTTL string         `yaml:"cache_ttl"`
	Options  map[string]any `yaml:",inline"`
}

func (p ProviderConfig) TTL() time.Duration {
	d, _ := time.ParseDuration(p.CacheTTL)
	return d
}

// Caller identifies an application. A request matches when ANY configured
// identifier matches (cert CN, AppID, or source CIDR).
type Caller struct {
	Name   string   `yaml:"name"`
	CertCN string   `yaml:"cert_cn"`
	AppID  string   `yaml:"app_id"`
	CIDRs  []string `yaml:"cidrs"`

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
		if c.Admin.TokenEnv == "" && c.Admin.TokenFile == "" {
			return fmt.Errorf("admin.listen requires admin.token_env or admin.token_file")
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
