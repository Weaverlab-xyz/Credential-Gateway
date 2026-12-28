package config

import (
	"fmt"
	"net/url"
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
	ClientCA string `yaml:"client_ca"`     // enables mTLS caller identity (verify if given)
	Insecure bool   `yaml:"insecure_http"` // lab only, or behind a load balancer that ends TLS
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

func (r ReverseConfig) validate() error {
	if !r.Enabled() {
		if r.CertFile != "" || r.KeyFile != "" || r.ClientCA != "" || r.Insecure || r.ProxyProtocol || len(r.AllowedOrigins) > 0 || r.MaxStreamLife != "" || r.StreamIdleTimeout != "" {
			return fmt.Errorf("reverse has settings but no listen address")
		}
		return nil
	}
	if !r.Insecure && (r.CertFile == "" || r.KeyFile == "") {
		return fmt.Errorf("reverse.listen requires tls_cert and tls_key (or insecure_http: true for lab use)")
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
	return nil
}
