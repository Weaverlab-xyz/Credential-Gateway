// Package provider defines the safe-agnostic interface the gateway uses to
// fetch credentials. Concrete safes (Password Safe, Secrets Safe, Workload
// Credentials) live in sub-packages and register through a Factory.
package provider

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"time"
)

// Ref identifies a credential inside a safe. Keys are provider specific, e.g.
// passwordsafe: system, account; secretssafe: path, title; workloadcreds: folder, name.
type Ref map[string]string

// Secret is a fetched credential. Fields hold every value the safe returned
// (commonly "username" and "password"). Release must be called when the caller
// is finished (e.g. Password Safe check-in); it is never nil.
type Secret struct {
	Fields       map[string]string
	ChangeMarker string
	Release      func(context.Context) error
	// CacheUntil, when set, lets the broker reuse this secret until then even if
	// the provider has no cache_ttl (dynamic secrets: one lease serves many calls).
	CacheUntil time.Time
	// Revoke, when set, is called once when the broker drops the secret
	// (eviction or shutdown), e.g. to revoke a dynamic-secret lease. Best effort.
	Revoke func(context.Context) error
}

// Field returns a field value and whether it exists.
func (s *Secret) Field(name string) (string, bool) {
	v, ok := s.Fields[name]
	return v, ok
}

// Zero overwrites the in-memory field values as best Go allows.
func (s *Secret) Zero() {
	for k := range s.Fields {
		s.Fields[k] = ""
		delete(s.Fields, k)
	}
}

// Provider fetches secrets from one safe instance.
type Provider interface {
	Name() string
	Type() string
	Get(ctx context.Context, ref Ref) (*Secret, error)
}

// Pinger is optionally implemented to verify credentials and reachability
// without reading any secret. Used by the admin console's Test connection.
type Pinger interface {
	Ping(ctx context.Context) error
}

// Revalidator is optionally implemented by safes that can say whether a secret has changed
// without reading it. marker is the Secret.ChangeMarker captured when the value was cached.
// Implementations must use a metadata-only request: no secret value is fetched and, for
// Password Safe, no request is created or checked out. A false result (or an error) makes
// the broker do a full fetch, so an implementation must never report unchanged when unsure.
type Revalidator interface {
	Revalidate(ctx context.Context, ref Ref, marker string) (unchanged bool, err error)
}

// InlineSecretKeys are config keys that must never hold a literal value; they
// must use the _env or _file form. Enforced by the admin console.
var InlineSecretKeys = []string{"api_key", "client_secret", "token", "runas_password", "pat"}

// Sentinel errors providers should wrap so callers can map to HTTP statuses.
var (
	ErrNotFound     = errors.New("secret not found")
	ErrForbidden    = errors.New("safe denied access")
	ErrUnauthorized = errors.New("safe authentication failed")
	ErrRateLimited  = errors.New("safe rate limited")
)

// Factory builds a provider from its raw config block.
type Factory func(name string, cfg map[string]any) (Provider, error)

var factories = map[string]Factory{}

// Register adds a provider type. Called from sub-package registration helpers.
func Register(typ string, f Factory) { factories[typ] = f }

// Types lists registered provider types.
func Types() []string {
	out := make([]string, 0, len(factories))
	for k := range factories {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// New builds a provider of the given type.
func New(typ, name string, cfg map[string]any) (Provider, error) {
	f, ok := factories[typ]
	if !ok {
		return nil, fmt.Errorf("unknown provider type %q (known: %v)", typ, Types())
	}
	return f(name, cfg)
}

// Str reads a string option from a raw config map.
func Str(cfg map[string]any, key string) string {
	if v, ok := cfg[key].(string); ok {
		return v
	}
	return ""
}

// Bool reads a bool option from a raw config map.
func Bool(cfg map[string]any, key string) bool {
	v, _ := cfg[key].(bool)
	return v
}

func NopRelease(context.Context) error { return nil }
