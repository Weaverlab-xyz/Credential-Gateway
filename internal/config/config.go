// Package config loads and validates the gateway configuration.
package config

import (
	"fmt"
	"github.com/Weaverlab-xyz/Credential-Gateway/internal/tlsutil"
	"net"
	"net/url"
	"os"
	"strings"
	"time"
)

type Config struct {
	// TLS sets the key-exchange policy for every listener and outbound connection (restart to change).
	TLS     TLSConfig     `yaml:"tls,omitempty"`
	CCP     CCPConfig     `yaml:"ccp"`
	Proxy   ProxyConfig   `yaml:"proxy"`
	Reverse ReverseConfig `yaml:"reverse"`
	// Spiffe lets callers be matched by SPIFFE ID (see SpiffeMatch).
	Spiffe    *SpiffeConfig `yaml:"spiffe,omitempty"`
	Admin     AdminConfig   `yaml:"admin"`
	AuditFile string        `yaml:"audit_file"`
	// AuditSinks forward each audit entry to a log collector (syslog or a webhook) as it is written.
	// The audit file stays the record; a change here needs a restart.
	AuditSinks []AuditSink      `yaml:"audit_sinks,omitempty"`
	Connectors string           `yaml:"connectors_dir"`
	Providers  []ProviderConfig `yaml:"providers"`
	Callers    []Caller         `yaml:"callers"`
	Accounts   []CCPAccount     `yaml:"ccp_accounts"`
	Ops        OpsConfig        `yaml:"ops"`
	// Approvers are external systems that hold approvals (see Approval.Approver).
	Approvers []Approver `yaml:"approvers,omitempty"`

	// FleetSize is how many gateway instances share the Safes' rate-limit budget (Kubernetes
	// replicas). Each Safe's rate_limit_rps is divided by it. Use the MAXIMUM replica count if autoscaling.
	FleetSize int `yaml:"fleet_size,omitempty"`
	// ShutdownDelay keeps serving (but reports not-ready) for this long after a stop signal so a
	// load balancer or Kubernetes Service stops sending traffic first, e.g. "5s". Max 60s.
	ShutdownDelay string `yaml:"shutdown_delay,omitempty"`
	// LogFormat is "text" (default) or "json" (one JSON object per line, for log collectors).
	LogFormat string `yaml:"log_format,omitempty"`
	// WatchConfig re-reads the config when the file (or the connectors folder) changes, checked
	// at this interval, e.g. "10s". Needed for Kubernetes ConfigMaps. Empty = off.
	WatchConfig string `yaml:"watch_config,omitempty"`

	// TrustedProxies are the addresses of load balancers or proxies in front of the gateway. Only
	// connections from these may supply the real client address (PROXY protocol, X-Forwarded-For).
	// Anything else is ignored, so a client cannot claim to be someone it is not.
	TrustedProxies []string `yaml:"trusted_proxies,omitempty"`

	// AuditHeaders are request headers copied into the audit log as "asserted": what the client says
	// about itself (an agent id, a task id), kept apart from the verified actor. A CCP request's
	// Reason parameter is always recorded the same way.
	AuditHeaders []string `yaml:"audit_headers,omitempty"`

	trustedNets []*net.IPNet
}

// TLSConfig is the gateway-wide TLS policy. KeyExchange is "default" (or empty: Go's defaults, which
// include the hybrid post-quantum X25519MLKEM768 on TLS 1.3), "classical-only" or "pq-required".
// See docs/post-quantum.md before changing it.
type TLSConfig struct {
	KeyExchange string `yaml:"key_exchange,omitempty"`
}

// TrustedNets are TrustedProxies parsed by Validate.
func (c *Config) TrustedNets() []*net.IPNet { return c.trustedNets }

// OpsConfig is the operations listener for probes and metrics. It serves /healthz, /readyz and
// /metrics with no authentication and never returns a secret; bind it to a pod or admin
// network only. Empty Listen = disabled.
type OpsConfig struct {
	Listen string `yaml:"listen"`
}

type CCPConfig struct {
	Listen   string `yaml:"listen"` // empty = disabled
	CertFile string `yaml:"tls_cert"`
	KeyFile  string `yaml:"tls_key"`
	ClientCA string `yaml:"client_ca"`     // enables mTLS (verify if given)
	Insecure bool   `yaml:"insecure_http"` // lab only: serve plain HTTP (or behind a load balancer that ends TLS)
	// TLSSpiffe presents the gateway's own X.509-SVID (from spiffe.workload_api, rotated automatically)
	// instead of tls_cert and tls_key.
	TLSSpiffe bool `yaml:"tls_spiffe,omitempty"`
	// ProxyProtocol reads the PROXY protocol (v1/v2) header a TCP load balancer sends so the real
	// client address is known. Accepted only from trusted_proxies.
	ProxyProtocol bool `yaml:"proxy_protocol,omitempty"`
	// CallerRateLimitRPS and CallerRateLimitBurst cap how fast any one caller may fetch credentials
	// (requests per second for the whole fleet; each instance takes its share). 0 = no cap.
	CallerRateLimitRPS   float64 `yaml:"caller_rate_limit_rps,omitempty"`
	CallerRateLimitBurst int     `yaml:"caller_rate_limit_burst,omitempty"`
	// ActorRateLimitRPS and ActorRateLimitBurst do the same per verified actor (one agent run, one
	// pod), so one looping run cannot use up the budget of the others behind the same caller.
	ActorRateLimitRPS   float64 `yaml:"actor_rate_limit_rps,omitempty"`
	ActorRateLimitBurst int     `yaml:"actor_rate_limit_burst,omitempty"`
}

// AdminConfig configures the web console. Until OIDC/SSO lands, admins sign
// in with a bootstrap token supplied by reference (never stored in config).
type AdminConfig struct {
	Listen   string `yaml:"listen"` // empty = disabled; default to loopback
	CertFile string `yaml:"tls_cert"`
	KeyFile  string `yaml:"tls_key"`
	Insecure bool   `yaml:"insecure_http"` // lab only
	// ReadOnly makes the console a viewer: saves and deletes are refused (configuration is managed
	// declaratively, e.g. a Kubernetes ConfigMap) while Test and Clear cache still work.
	ReadOnly  bool   `yaml:"read_only,omitempty"`
	TokenEnv  string `yaml:"token_env"`
	TokenFile string `yaml:"token_file"`
	// OIDC enables SSO (authorization code + PKCE, public client: no client secret).
	// The admin token above may stay configured as a break-glass fallback.
	OIDC OIDCConfig `yaml:"oidc"`
	// API lets automation call the management API with OAuth 2.0 access tokens (see docs/management-api.md).
	API AdminAPIConfig `yaml:"api"`
	// Entitle serves the remote-adapter API an access manager uses to assign console roles.
	Entitle Entitle `yaml:"entitle"`
	// Theme sets the console's colors and product name (see docs/admin-guide.md).
	Theme ThemeConfig `yaml:"theme,omitempty"`
}

type OIDCConfig struct {
	Issuer      string   `yaml:"issuer"`       // https://login.example.com/...
	ClientID    string   `yaml:"client_id"`    // public client registered at the IdP
	RedirectURL string   `yaml:"redirect_url"` // https://gateway:9443/auth/callback
	Scopes      []string `yaml:"scopes"`       // openid is always added; default profile email
	// Admin authorization is default deny: at least one rule is required.
	GroupClaim    string `yaml:"group_claim"`    // e.g. groups
	AdminGroup    string `yaml:"admin_group"`    // may read and change configuration (and approve, unless approver_group is set)
	ApproverGroup string `yaml:"approver_group"` // may read and approve or deny requests, not change configuration
	ReaderGroup   string `yaml:"reader_group"`   // may only look
	// SessionTTL is how long a sign-in lasts (default 8h, from 5m to 24h). Groups are read at sign-in, so
	// when an access manager takes someone out of a group the change reaches the console at the next one.
	SessionTTL           string   `yaml:"session_ttl"`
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
	// ProxyProtocol reads the PROXY protocol header from a TCP load balancer. Accepted only from trusted_proxies.
	ProxyProtocol bool `yaml:"proxy_protocol,omitempty"`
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
	CacheRefreshAhead string `yaml:"cache_refresh_ahead,omitempty"`
	CacheConditional  *bool  `yaml:"cache_conditional,omitempty"`
	// CacheStaleIfError: serve a cached value this much past its ttl when the Safe is unreachable. Default off.
	CacheStaleIfError string `yaml:"cache_stale_if_error,omitempty"`
	// CacheNegativeTTL remembers "not found" for this long (max 5m). Default off.
	CacheNegativeTTL string `yaml:"cache_negative_ttl,omitempty"`
	// RateLimitRPS is the whole fleet's budget for this Safe in API calls per second (0 = no
	// budget); each instance gets RateLimitRPS / fleet_size. RateLimitBurst is the bucket size.
	RateLimitRPS   float64        `yaml:"rate_limit_rps,omitempty"`
	RateLimitBurst int            `yaml:"rate_limit_burst,omitempty"`
	Options        map[string]any `yaml:",inline"`
}

// CCPAccount maps a CCP-style (AppID, Safe, Object) query to a safe secret.
type CCPAccount struct {
	Safe     string            `yaml:"safe"`
	Object   string            `yaml:"object"`
	Provider string            `yaml:"provider"`
	Ref      map[string]string `yaml:"ref"`
	Callers  []string          `yaml:"callers"`
	// Cache overrides the Safe's default cache policy for this account.
	Cache CachePolicy `yaml:"cache,omitempty"`
	// Approval makes a human approve before this account's credential is handed out.
	Approval Approval `yaml:"approval,omitempty"`
	// Attributes a CCP client may filter by (UserName, Address, Database, PolicyID). An account
	// declares the ones it has; a request that supplies a filter the account does not declare is
	// refused, and one that supplies a different value is treated as not found. Declared values are
	// also returned in the response when the secret has no such field.
	UserName string `yaml:"username,omitempty"`
	Address  string `yaml:"address,omitempty"`
	Database string `yaml:"database,omitempty"`
	PolicyID string `yaml:"policy_id,omitempty"`
	// ContentField names the secret's field to return as Content, for secrets whose fields are not
	// called password, text or content (a Workload Credentials secret can have any field names).
	// Empty: password, then text, then content.
	ContentField string `yaml:"content_field,omitempty"`
}

func Load(path string) (*Config, error) {
	b, err := os.ReadFile(path) //nolint:gosec // operator-supplied config path
	if err != nil {
		return nil, err
	}
	var c Config
	if err := DecodeStrict(b, &c); err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	return &c, c.Validate()
}

func (c *Config) Validate() error {
	if err := tlsutil.Validate(c.TLS.KeyExchange); err != nil {
		return err
	}
	if c.FleetSize < 0 {
		return fmt.Errorf("fleet_size must not be negative")
	}
	switch c.LogFormat {
	case "", "text", "json":
	default:
		return fmt.Errorf("log_format must be text or json, got %q", c.LogFormat)
	}
	if d, set, err := ParseCacheDuration(c.ShutdownDelay); err != nil {
		return fmt.Errorf("shutdown_delay: %w", err)
	} else if set && d > 60*time.Second {
		return fmt.Errorf("shutdown_delay %s is over the 60s limit (Kubernetes' default grace period is 30s)", d)
	}
	if d, set, err := ParseCacheDuration(c.WatchConfig); err != nil {
		return fmt.Errorf("watch_config: %w", err)
	} else if set && d > 0 && d < time.Second {
		return fmt.Errorf("watch_config %s is too frequent; use at least 1s", d)
	}
	for i, s := range c.AuditSinks {
		if err := s.validate(i); err != nil {
			return err
		}
	}
	approvers := map[string]bool{}
	for _, ap := range c.Approvers {
		if err := ap.validate(); err != nil {
			return err
		}
		if approvers[ap.Name] {
			return fmt.Errorf("duplicate approver name %q", ap.Name)
		}
		approvers[ap.Name] = true
	}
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
		if p.RateLimitRPS < 0 || p.RateLimitBurst < 0 {
			return fmt.Errorf("safe %s: rate_limit_rps and rate_limit_burst must not be negative", p.Name)
		}
		names[p.Name] = true
	}
	callers := map[string]bool{}
	if err := c.Spiffe.validate(); err != nil {
		return err
	}
	for i := range c.Callers {
		cl := &c.Callers[i]
		if cl.Name == "" {
			return fmt.Errorf("every caller needs a name")
		}
		if err := cl.validate(); err != nil {
			return err
		}
		if cl.Spiffe != nil {
			if err := c.Spiffe.validateMatch(cl.Name, cl.Spiffe); err != nil {
				return err
			}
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
		if err := a.Approval.Validate("ccp account " + a.Safe + "/" + a.Object); err != nil {
			return err
		}
		if a.Approval.Approver != "" && !approvers[a.Approval.Approver] {
			return fmt.Errorf("ccp account %s/%s: approval.approver %q is not in approvers", a.Safe, a.Object, a.Approval.Approver)
		}
		for k, v := range map[string]string{"username": a.UserName, "address": a.Address, "database": a.Database, "policy_id": a.PolicyID, "content_field": a.ContentField} {
			if len(v) > 256 || strings.ContainsAny(v, "\r\n\x00") {
				return fmt.Errorf("ccp account %s/%s: %s is too long or has a control character", a.Safe, a.Object, k)
			}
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
	for _, h := range c.AuditHeaders {
		if !validHeaderName.MatchString(h) {
			return fmt.Errorf("audit_headers: %q is not a valid header name", h)
		}
		if l := strings.ToLower(h); l == "authorization" || l == "proxy-authorization" || l == "cookie" {
			return fmt.Errorf("audit_headers: %s carries credentials and must not be logged", h)
		}
	}
	c.trustedNets = nil
	for _, t := range c.TrustedProxies {
		n, err := parseNetOrIP(t)
		if err != nil {
			return fmt.Errorf("trusted_proxies: %w", err)
		}
		c.trustedNets = append(c.trustedNets, n)
	}
	if c.CCP.CallerRateLimitRPS < 0 || c.CCP.CallerRateLimitBurst < 0 || c.CCP.ActorRateLimitRPS < 0 || c.CCP.ActorRateLimitBurst < 0 {
		return fmt.Errorf("ccp rate limits (caller_rate_limit_*, actor_rate_limit_*) must not be negative")
	}
	if err := c.Reverse.validate(c.Callers); err != nil {
		return err
	}
	if (c.CCP.ProxyProtocol || c.Proxy.ProxyProtocol || c.Reverse.ProxyProtocol) && len(c.trustedNets) == 0 {
		return fmt.Errorf("proxy_protocol needs trusted_proxies: only your load balancer may supply the client address")
	}
	if c.CCP.Listen != "" && !c.CCP.Insecure && !c.CCP.TLSSpiffe && (c.CCP.CertFile == "" || c.CCP.KeyFile == "") {
		return fmt.Errorf("ccp.listen requires tls_cert and tls_key, or tls_spiffe (or insecure_http: true for lab use)")
	}
	if err := c.Spiffe.validateTLSSpiffe("ccp", c.CCP.TLSSpiffe, c.CCP.CertFile, c.CCP.KeyFile, c.CCP.Insecure); err != nil {
		return err
	}
	if err := c.Spiffe.validateTLSSpiffe("reverse", c.Reverse.TLSSpiffe, c.Reverse.CertFile, c.Reverse.KeyFile, c.Reverse.Insecure); err != nil {
		return err
	}
	if m := c.Proxy.MITM; m.Enabled() && (m.CACert == "" || m.CAKey == "") {
		return fmt.Errorf("proxy.mitm needs both ca_cert and ca_key")
	}
	if err := c.Admin.Theme.validate(); err != nil {
		return err
	}
	if c.Admin.Entitle.Enabled() && c.Admin.Listen == "" {
		return fmt.Errorf("admin.entitle needs admin.listen: the adapter is served by the admin listener")
	}
	if c.Admin.API.Enabled() && c.Admin.Listen == "" {
		return fmt.Errorf("admin.api needs admin.listen: the API is served by the admin listener")
	}
	if c.Admin.Listen != "" {
		if c.Admin.TokenEnv == "" && c.Admin.TokenFile == "" && !c.Admin.OIDC.Enabled() && !c.Admin.API.Enabled() {
			return fmt.Errorf("admin.listen requires admin.token_env / admin.token_file, admin.oidc and/or admin.api")
		}
		if err := c.Admin.API.validate(); err != nil {
			return err
		}
		if err := c.Admin.OIDC.validate(c.Admin.Insecure); err != nil {
			return err
		}
		if err := c.Admin.Entitle.validate(c.Admin); err != nil {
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
	if o.AdminGroup == "" && o.ApproverGroup == "" && o.ReaderGroup == "" && len(o.AllowedSubjects) == 0 && len(o.AllowedEmails) == 0 {
		return fmt.Errorf("admin.oidc needs admin_group, approver_group, reader_group, allowed_subjects or allowed_emails: refusing to let every SSO user in")
	}
	groups := map[string]string{}
	for _, f := range []struct{ field, group string }{{"admin_group", o.AdminGroup}, {"approver_group", o.ApproverGroup}, {"reader_group", o.ReaderGroup}} {
		if f.group == "" {
			continue
		}
		if o.GroupClaim == "" {
			return fmt.Errorf("admin.oidc.%s requires group_claim", f.field)
		}
		if other, dup := groups[f.group]; dup {
			return fmt.Errorf("admin.oidc: %s and %s name the same group %q", f.field, other, f.group)
		}
		groups[f.group] = f.field
	}
	if _, err := o.sessionTTL(); err != nil {
		return fmt.Errorf("admin.oidc.session_ttl: %w", err)
	}
	return nil
}

func (o OIDCConfig) sessionTTL() (time.Duration, error) {
	d, set, err := ParseCacheDuration(o.SessionTTL)
	if err != nil {
		return 0, err
	}
	if !set {
		return 8 * time.Hour, nil
	}
	if d < 5*time.Minute || d > 24*time.Hour {
		return 0, fmt.Errorf("must be between 5m and 24h")
	}
	return d, nil
}

// SessionLife is how long an SSO sign-in lasts.
func (o OIDCConfig) SessionLife() time.Duration {
	d, err := o.sessionTTL()
	if err != nil {
		return 8 * time.Hour
	}
	return d
}
