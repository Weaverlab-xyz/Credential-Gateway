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

	"github.com/beyondtrust-se/ccgateway/internal/provider"
)

type entry struct {
	mu      sync.Mutex
	fields  map[string]string
	expires time.Time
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
// for Password Safe where check-in may rotate the password).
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
	ttl := b.ttl[name]
	if ttl <= 0 {
		return b.fetch(ctx, p, ref)
	}
	k := key(name, ref)
	b.mu.Lock()
	e := b.cache[k]
	if e == nil {
		e = &entry{}
		b.cache[k] = e
	}
	b.mu.Unlock()

	e.mu.Lock() // also dedupes concurrent fetches of the same key
	defer e.mu.Unlock()
	if e.fields != nil && time.Now().Before(e.expires) {
		return clone(e.fields), nil
	}
	zero(e.fields)
	f, err := b.fetch(ctx, p, ref)
	if err != nil {
		e.fields = nil
		return nil, err
	}
	e.fields, e.expires = clone(f), time.Now().Add(ttl)
	return f, nil
}

func (b *Broker) fetch(ctx context.Context, p provider.Provider, ref provider.Ref) (map[string]string, error) {
	s, err := p.Get(ctx, ref)
	if err != nil {
		return nil, err
	}
	out := clone(s.Fields)
	s.Zero()
	if s.Release != nil {
		if err := s.Release(context.WithoutCancel(ctx)); err != nil {
			return nil, fmt.Errorf("release: %w", err)
		}
	}
	return out, nil
}

// Close zeroes the cache.
func (b *Broker) Close() {
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, e := range b.cache {
		e.mu.Lock()
		zero(e.fields)
		e.fields = nil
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
