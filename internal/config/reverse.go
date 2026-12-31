package config

import (
	"fmt"
	"net/url"
	"os"
	"strings"
	"time"
)

// ReverseConfig is the reverse-proxy listener: clients that cannot be pointed at a forward proxy, such as an
// MCP client that is given a URL and a header, call https://<gateway>/<connector path>/... with their own
// gateway identity, and the gateway adds the upstream's credential from a Safe. See docs/reverse-proxy.md.
type ReverseConfig struct {
	Listen   string `yaml:"listen"` // empty = disabled
	CertFile string `yaml:"tls_cert"`
	KeyFile  string `yaml:"tls_key"`
	ClientCA string `yaml:"client_ca"` // enables mTLS caller identity (verify if given)
	// TLSSpiffe presents the gateway's own X.509-SVID (from spiffe.workload_api) instead of tls_cert and tls_key.
	TLSSpiffe bool `yaml:"tls_spiffe,omitempty"`
	Insecure  bool `yaml:"insecure_http"` // lab only, or behind a load balancer that ends TLS
	// ProxyProtocol reads the PROXY protocol header a TCP load balancer sends. Accepted only from trusted_proxies.
	ProxyProtocol bool `yaml:"proxy_protocol,omitempty"`
	// AllowedOrigins are the browser origins that may call the listener. A request with an Origin header
	// that is not listed is refused; agent clients send none. Default: none allowed.
	AllowedOrigins []string `yaml:"allowed_origins,omitempty"`
	// MaxStreamLife bounds one request, which for a stream (server-sent events) is how long it may stay open
	// (default 1h, from 1m to 24h). A stream also ends when its caller expires or is revoked.
	MaxStreamLife string `yaml:"max_stream_life,omitempty"`
	// StreamIdleTimeout ends a request that moves no bytes for this long (30s to 24h). Default off: a quiet
	// stream that waits for server notifications is legitimate, and MCP clients resume with Last-Event-ID.
	StreamIdleTimeout string `yaml:"stream_idle_timeout,omitempty"`
	// OAuth lets connectors with reverse.oauth tell MCP clients where to sign in (RFC 9728 discovery). The
	// gateway issues no tokens: callers still present an OIDC access token that a caller's jwt block verifies.
	OAuth *ReverseOAuth `yaml:"oauth,omitempty"`
}

// ReverseOAuth is what the gateway advertises to a client that arrives without a valid token.
type ReverseOAuth struct {
	// How clients are told the address of the reverse listener. Set exactly one. The address is never taken
	// from the request alone, so a forged Host header cannot change what clients are told.
	//
	// PublicURL is the address (https, host and port only).
	PublicURL string `yaml:"public_url,omitempty"`
	// PublicURLEnv names an environment variable that holds that address, for a deployment where it is only
	// known after the first start. The variable must be set when the configuration loads.
	PublicURLEnv string `yaml:"public_url_env,omitempty"`
	// PublicHosts lists the host names (with :port if not 443) clients use. The address advertised is
	// https:// plus the request's Host header, and only when that header is in the list.
	PublicHosts []string `yaml:"public_hosts,omitempty"`
	resolved    string   // public_url, or the value of public_url_env, once loaded
	// AuthorizationServers are the issuers a client may sign in with. Each must be the issuer of a caller's jwt block.
	AuthorizationServers []string `yaml:"authorization_servers"`
	// Scopes are advertised as scopes_supported (optional).
	Scopes []string `yaml:"scopes,omitempty"`
}

// IdleTimeout is how long a request may move no bytes before it is ended (0 = never).
func (r ReverseConfig) IdleTimeout() time.Duration {
	d, set, err := ParseCacheDuration(r.StreamIdleTimeout)
	if err != nil || !set {
		return 0
	}
	return d
}

// Enabled reports whether the listener is on.
func (r ReverseConfig) Enabled() bool { return r.Listen != "" }

// StreamLife is the longest one request may last.
func (r ReverseConfig) StreamLife() time.Duration {
	d, set, err := ParseCacheDuration(r.MaxStreamLife)
	if err != nil || !set || d <= 0 {
		return time.Hour
	}
	return d
}

// OriginAllowed reports whether a request's Origin header may pass.
func (r ReverseConfig) OriginAllowed(origin string) bool {
	for _, o := range r.AllowedOrigins {
		if strings.EqualFold(o, origin) {
			return true
		}
	}
	return false
}

func (r ReverseConfig) validate(callers []Caller) error {
	if !r.Enabled() {
		if r.CertFile != "" || r.KeyFile != "" || r.ClientCA != "" || r.TLSSpiffe || r.Insecure || r.ProxyProtocol || len(r.AllowedOrigins) > 0 || r.MaxStreamLife != "" || r.StreamIdleTimeout != "" || r.OAuth != nil {
			return fmt.Errorf("reverse has settings but no listen address")
		}
		return nil
	}
	if !r.Insecure && !r.TLSSpiffe && (r.CertFile == "" || r.KeyFile == "") {
		return fmt.Errorf("reverse.listen requires tls_cert and tls_key, or tls_spiffe (or insecure_http: true for lab use)")
	}
	for _, o := range r.AllowedOrigins {
		u, err := url.Parse(o)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.Path != "" || u.RawQuery != "" || u.User != nil {
			return fmt.Errorf("reverse.allowed_origins: %q must look like https://app.example.com (scheme and host, nothing more)", o)
		}
	}
	d, set, err := ParseCacheDuration(r.MaxStreamLife)
	if err != nil {
		return fmt.Errorf("reverse.max_stream_life: %w", err)
	}
	if set && (d < time.Minute || d > 24*time.Hour) {
		return fmt.Errorf("reverse.max_stream_life must be between 1m and 24h")
	}
	idle, set, err := ParseCacheDuration(r.StreamIdleTimeout)
	if err != nil {
		return fmt.Errorf("reverse.stream_idle_timeout: %w", err)
	}
	if set && idle != 0 && (idle < 30*time.Second || idle > 24*time.Hour) {
		return fmt.Errorf("reverse.stream_idle_timeout must be between 30s and 24h (or off)")
	}
	return r.validateOAuth(callers)
}

func (r ReverseConfig) validateOAuth(callers []Caller) error {
	o := r.OAuth
	if o == nil {
		return nil
	}
	set := 0
	for _, on := range []bool{o.PublicURL != "", o.PublicURLEnv != "", len(o.PublicHosts) > 0} {
		if on {
			set++
		}
	}
	if set != 1 {
		return fmt.Errorf("reverse.oauth needs exactly one of public_url, public_url_env or public_hosts")
	}
	switch {
	case o.PublicURL != "":
		if err := checkPublicURL("reverse.oauth.public_url", o.PublicURL); err != nil {
			return err
		}
		o.resolved = strings.TrimRight(o.PublicURL, "/")
	case o.PublicURLEnv != "":
		v := strings.TrimSpace(os.Getenv(o.PublicURLEnv))
		if v == "" {
			return fmt.Errorf("reverse.oauth.public_url_env: the environment variable %s is not set", o.PublicURLEnv)
		}
		if err := checkPublicURL("reverse.oauth.public_url_env ("+o.PublicURLEnv+")", v); err != nil {
			return err
		}
		o.resolved = strings.TrimRight(v, "/")
	default:
		for _, h := range o.PublicHosts {
			if err := checkPublicURL("reverse.oauth.public_hosts", "https://"+h); err != nil || strings.Contains(h, "/") {
				return fmt.Errorf("reverse.oauth.public_hosts: %q must be a host name, with :port if it is not 443", h)
			}
		}
	}
	if len(o.AuthorizationServers) == 0 {
		return fmt.Errorf("reverse.oauth.authorization_servers needs at least one issuer")
	}
	for _, as := range o.AuthorizationServers {
		au, err := url.Parse(as)
		if err != nil || au.Scheme != "https" || au.Host == "" {
			return fmt.Errorf("reverse.oauth.authorization_servers: %q must be an https URL", as)
		}
		found := false
		for _, c := range callers {
			if c.JWT != nil && c.JWT.Issuer == as {
				found = true
				break
			}
		}
		if !found {
			return fmt.Errorf("reverse.oauth.authorization_servers: %q is not the jwt issuer of any caller, so no client could sign in with it", as)
		}
	}
	return nil
}

func checkPublicURL(what, v string) error {
	u, err := url.Parse(v)
	if err != nil || u.Scheme != "https" || u.Host == "" || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.User != nil || u.Fragment != "" {
		return fmt.Errorf("%s %q must look like https://gateway.example.com (https, host and port only)", what, v)
	}
	return nil
}

// BaseFor is the address to advertise to a client that reached the listener with the given Host header:
// the configured address, or https:// plus the host when it is one of public_hosts. ok is false when there
// is nothing safe to advertise (a host that is not listed).
func (o *ReverseOAuth) BaseFor(host string) (base string, ok bool) {
	if o.resolved != "" {
		return o.resolved, true
	}
	if o.PublicURL != "" {
		return strings.TrimRight(o.PublicURL, "/"), true
	}
	for _, h := range o.PublicHosts {
		if strings.EqualFold(h, host) {
			return "https://" + strings.ToLower(h), true
		}
	}
	return "", false
}
