// Package broker resolves (provider, ref) to a secret. It owns the registry of
// provider instances, optional per-provider TTL caching, and guaranteed release.
package broker

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Weaverlab-xyz/Credential-Gateway/internal/provider"
)

type entry struct {
	mu      sync.Mutex
	fields  map[string]string
	expires time.Time
	revoke  func(context.Context) error
}

// drop zeroes the cached value and revokes any lease. Caller holds e.mu.
func (e *entry) drop() {
	zero(e.fields)
	e.fields = nil
	if e.revoke != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		_ = e.revoke(ctx) // best effort: some leases (e.g. AWS STS) cannot be revoked
		cancel()
		e.revoke = nil
	}
}

type Broker struct {
	providers map[string]provider.Provider
	ttl       map[string]time.Duration
	mu        sync.Mutex
	cache     map[string]*entry
}

func New() *Broker {
	return &Broker{providers: map[string]provider.Provider{}, ttl: map[string]time.Duration{}, cache: map[string]*entry{}}
}

// Add registers a provider with a cache TTL (0 = never cache, the safe default
// for Password Safe where check-in may rotate the password). Secrets that carry
// their own expiry (dynamic secrets) are cached until then regardless.
func (b *Broker) Add(p provider.Provider, ttl time.Duration) {
	b.providers[p.Name()] = p
	b.ttl[p.Name()] = ttl
}

func (b *Broker) Has(name string) bool { _, ok := b.providers[name]; return ok }

func key(name string, ref provider.Ref) string {
	ks := make([]string, 0, len(ref))
	for k := range ref {
		ks = append(ks, k)
	}
	sort.Strings(ks)
	var sb strings.Builder
	sb.WriteString(name)
	for _, k := range ks {
		fmt.Fprintf(&sb, "|%s=%s", k, ref[k])
	}
	return sb.String()
}

// Get returns a private copy of the secret's fields. The provider-side hold
// (e.g. Password Safe request) is released before returning.
func (b *Broker) Get(ctx context.Context, name string, ref provider.Ref) (map[string]string, error) {
	p, ok := b.providers[name]
	if !ok {
		return nil, fmt.Errorf("unknown provider %q", name)
	}
	k := key(name, ref)
	b.mu.Lock()
	e := b.cache[k]
	if e == nil {
		e = &entry{}
		b.cache[k] = e
	}
	b.mu.Unlock()

	e.mu.Lock() // also dedupes concurrent fetches (and lease generation) of the same key
	defer e.mu.Unlock()
	if e.fields != nil && time.Now().Before(e.expires) {
		return clone(e.fields), nil
	}
	e.drop()

	s, err := p.Get(ctx, ref)
	if err != nil {
		return nil, err
	}
	out := clone(s.Fields)
	if s.Release != nil {
		if err := s.Release(context.WithoutCancel(ctx)); err != nil {
			s.Zero()
			return nil, fmt.Errorf("release: %w", err)
		}
	}
	until := time.Time{}
	if ttl := b.ttl[name]; ttl > 0 {
		until = time.Now().Add(ttl)
	}
	if !s.CacheUntil.IsZero() && (until.IsZero() || s.CacheUntil.Before(until)) {
		until = s.CacheUntil
	}
	if until.After(time.Now()) {
		e.fields, e.expires, e.revoke = clone(out), until, s.Revoke
		s.Fields = nil // the cache owns its own copy
		return out, nil
	}
	// Not cacheable: hand the value out and let any lease expire on its own.
	// (Revoking here would kill the credential before the caller can use it.)
	s.Zero()
	return out, nil
}

// Close zeroes the cache and revokes outstanding leases.
func (b *Broker) Close() {
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, e := range b.cache {
		e.mu.Lock()
		e.drop()
		e.mu.Unlock()
	}
}

func clone(m map[string]string) map[string]string {
	o := make(map[string]string, len(m))
	for k, v := range m {
		o[k] = v
	}
	return o
}

func zero(m map[string]string) {
	for k := range m {
		m[k] = ""
	}
}
