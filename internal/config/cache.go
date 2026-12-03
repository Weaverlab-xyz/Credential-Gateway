package config

import (
	"fmt"
	"strings"
	"time"
)

// MaxCacheTTL caps any cache TTL. Caching a secret for longer than a day is almost
// certainly a mistake (rotation would leave callers with a dead credential), so it
// is refused rather than silently honored.
const MaxCacheTTL = 24 * time.Hour

// MaxNegativeTTL caps how long "not found" is remembered: a secret created in the meantime stays
// invisible that long, so it is kept short.
const MaxNegativeTTL = 5 * time.Minute

// CachePolicy is how a consumer wants secrets cached. On a connector or CCP account it
// overrides the Safe's default; an empty field inherits.
//
//	cache:
//	  ttl: 5m             # "off" (or 0s) disables caching for this consumer
//	  refresh_ahead: 30s  # refresh in the background when this much life remains
//	  conditional: true   # after ttl, check a cheap change marker instead of re-reading
//	  stale_if_error: 10m # if the Safe is down or rate limiting, serve the cached value this much longer
type CachePolicy struct {
	TTL          string `yaml:"ttl,omitempty"`
	RefreshAhead string `yaml:"refresh_ahead,omitempty"`
	Conditional  *bool  `yaml:"conditional,omitempty"`
	// StaleIfError lets a consumer keep using a cached value for this long past its ttl when the
	// Safe cannot be reached or is rate limiting. It never covers "not found", "forbidden" or an
	// authentication failure, so removing a secret or a permission still takes effect at once.
	StaleIfError string `yaml:"stale_if_error,omitempty"`
	// NegativeTTL remembers a "not found" answer for this long, so a client that keeps asking for a
	// secret that does not exist does not make the gateway ask the Safe every time. Max 5m.
	NegativeTTL string `yaml:"negative_ttl,omitempty"`
	// Warm reads the secret in the background when the gateway starts or its configuration changes,
	// so the first request is served from the cache. Connectors and CCP accounts only; needs a ttl.
	Warm bool `yaml:"warm,omitempty"`
}

// ParseCacheDuration parses a cache duration. An empty string means "not set" (inherit);
// "off", "none" and "0" mean an explicit zero (disabled).
func ParseCacheDuration(s string) (d time.Duration, set bool, err error) {
	s = strings.TrimSpace(s)
	switch strings.ToLower(s) {
	case "":
		return 0, false, nil
	case "off", "none", "0":
		return 0, true, nil
	}
	d, err = time.ParseDuration(s)
	if err != nil {
		return 0, true, fmt.Errorf("%q is not a duration like 30s, 5m or 1h (or \"off\")", s)
	}
	if d < 0 {
		return 0, true, fmt.Errorf("%q must not be negative", s)
	}
	return d, true, nil
}

// Validate checks a policy; where names it in error messages.
func (c CachePolicy) Validate(where string) error {
	ttl, ttlSet, err := ParseCacheDuration(c.TTL)
	if err != nil {
		return fmt.Errorf("%s: cache ttl: %w", where, err)
	}
	if ttl > MaxCacheTTL {
		return fmt.Errorf("%s: cache ttl %s is over the %s limit; a longer cache would outlive normal credential rotation", where, ttl, MaxCacheTTL)
	}
	ahead, aheadSet, err := ParseCacheDuration(c.RefreshAhead)
	if err != nil {
		return fmt.Errorf("%s: cache refresh_ahead: %w", where, err)
	}
	if stale, _, err := ParseCacheDuration(c.StaleIfError); err != nil {
		return fmt.Errorf("%s: cache stale_if_error: %w", where, err)
	} else if stale > MaxCacheTTL {
		return fmt.Errorf("%s: cache stale_if_error %s is over the %s limit", where, stale, MaxCacheTTL)
	}
	if neg, _, err := ParseCacheDuration(c.NegativeTTL); err != nil {
		return fmt.Errorf("%s: cache negative_ttl: %w", where, err)
	} else if neg > MaxNegativeTTL {
		return fmt.Errorf("%s: cache negative_ttl %s is over the %s limit", where, neg, MaxNegativeTTL)
	}
	if ttlSet && aheadSet && ttl > 0 && ahead >= ttl {
		return fmt.Errorf("%s: cache refresh_ahead (%s) must be shorter than ttl (%s)", where, ahead, ttl)
	}
	return nil
}

// CachePolicy returns the Safe's default policy from its flat cache_* fields.
func (p ProviderConfig) CachePolicy() CachePolicy {
	return CachePolicy{TTL: p.CacheTTL, RefreshAhead: p.CacheRefreshAhead, Conditional: p.CacheConditional, StaleIfError: p.CacheStaleIfError, NegativeTTL: p.CacheNegativeTTL}
}
