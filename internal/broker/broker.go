// Package broker resolves (safe, ref) to a secret. It owns the registry of safe
// providers, a per-consumer cache policy, and guaranteed release of safe-side holds.
//
// # Caching model
//
// Cached values live only in memory (never on disk) and are zeroed when dropped.
// Entries are keyed by safe + ref, so connectors that read the same secret share one
// copy, but each consumer judges freshness by ITS OWN policy: a connector with a
// short TTL never sees a value older than its TTL even if another connector with a
// long TTL fetched it. A policy with TTL 0 neither reads nor writes the cache, with one
// exception: dynamic secrets (leases) are always reused until they expire, because
// generating a new lease per request would be wasteful and revoking it early would
// break the caller.
//
// When an entry outlives its TTL and the safe supports it, the broker revalidates
// with a cheap metadata request (the item's change marker) instead of re-reading the
// secret: no value is fetched and, for Password Safe, nothing is checked out. Only a
// changed marker triggers a full fetch. With refresh-ahead, a hit near expiry
// refreshes the entry in the background so callers rarely wait.
//
// Stale-if-error: a consumer can opt in to keep using a value past its TTL while the safe is
// unreachable or rate limiting. It never covers a secret that is gone, a permission that was
// removed or a failed login, and never outlives a lease. While the safe is failing, the broker
// does not hit it on every request: it waits a few seconds between attempts.
package broker

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Weaverlab-xyz/Credential-Gateway/internal/provider"
)

// retryAfterFailure is how long the broker leaves a failing safe alone while it serves stale values.
const retryAfterFailure = 5 * time.Second

// Policy is how one consumer (a safe's default, a connector, a CCP account) wants
// secrets cached.
type Policy struct {
	TTL          time.Duration // how long a value is acceptable to this consumer; 0 = no caching
	RefreshAhead time.Duration // refresh in the background when this much life remains; 0 = off
	Conditional  bool          // after TTL, revalidate by change marker rather than re-fetching
	StaleIfError time.Duration // keep serving a value this long past TTL when the safe is unavailable; 0 = off
	NegativeTTL  time.Duration // remember "not found" this long; 0 = off
}

// Served tells a caller how its value was obtained. Attach one to the context with WithServed.
type Served struct {
	Stale bool
	Age   time.Duration
}

type servedKey struct{}

// WithServed returns a context that makes GetWith report, in the returned Served, whether the value
// came from the cache past its TTL because the safe was unavailable (so it can be audited).
func WithServed(ctx context.Context) (context.Context, *Served) {
	s := &Served{}
	return context.WithValue(ctx, servedKey{}, s), s
}

func note(ctx context.Context, age time.Duration) {
	if s, ok := ctx.Value(servedKey{}).(*Served); ok {
		s.Stale, s.Age = true, age
	}
}

// staleable reports whether a failure may be covered by a stale value: only outages and throttling.
func staleable(err error) bool {
	switch {
	case errors.Is(err, provider.ErrNotFound), errors.Is(err, provider.ErrForbidden), errors.Is(err, provider.ErrUnauthorized),
		errors.Is(err, provider.ErrApprovalPending), errors.Is(err, context.Canceled):
		return false
	}
	return true
}

type entry struct {
	mu       ctxMutex
	provider string
	ref      provider.Ref
	fields   map[string]string
	fetched  time.Time // when the value was last fetched or confirmed current
	// hardExpiry is imposed by the safe (a dynamic secret's lease); zero = none.
	hardExpiry time.Time
	marker     string
	revoke     func(context.Context) error

	negAt      time.Time // when the safe last said "not found" (zero = it did not)
	negErr     error
	retryAt    time.Time // while in the future, a failing safe is not asked again (stale values are served)
	refreshing bool
	dead       bool // removed from the cache; a late background refresh must discard its result

	hits, revalidated, refetched, ahead, stale int64
}

// dropLocked zeroes the value and revokes any lease. The caller holds e.mu.
func (e *entry) dropLocked() {
	zero(e.fields)
	e.fields = nil
	e.marker = ""
	if e.revoke != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		_ = e.revoke(ctx) // best effort: some leases (e.g. AWS STS) cannot be revoked
		cancel()
		e.revoke = nil
	}
	e.hardExpiry = time.Time{}
}

type totals struct{ hits, misses, revalidated, refetched, ahead, errors, stale, negative atomic.Int64 }

type Broker struct {
	providers map[string]provider.Provider
	defaults  map[string]Policy

	mu      sync.Mutex
	entries map[string]*entry

	bg     context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup
	t      totals
}

func New() *Broker {
	ctx, cancel := context.WithCancel(context.Background())
	return &Broker{providers: map[string]provider.Provider{}, defaults: map[string]Policy{},
		entries: map[string]*entry{}, bg: ctx, cancel: cancel}
}

// Add registers a safe with its default cache policy (the zero Policy caches nothing,
// the safe default for Password Safe where check-in may rotate the password).
func (b *Broker) Add(p provider.Provider, def Policy) {
	b.providers[p.Name()] = p
	b.defaults[p.Name()] = def
}

func (b *Broker) Has(name string) bool { _, ok := b.providers[name]; return ok }

// Default returns the safe's default policy.
func (b *Broker) Default(name string) Policy { return b.defaults[name] }

func key(name string, ref provider.Ref) string {
	ks := make([]string, 0, len(ref))
	for k := range ref {
		ks = append(ks, k)
	}
	sort.Strings(ks)
	s := name
	for _, k := range ks {
		s += fmt.Sprintf("|%s=%s", k, ref[k])
	}
	return s
}

func (b *Broker) entryFor(name string, ref provider.Ref) *entry {
	k := key(name, ref)
	b.mu.Lock()
	defer b.mu.Unlock()
	e := b.entries[k]
	if e == nil {
		cp := make(provider.Ref, len(ref))
		for rk, rv := range ref {
			cp[rk] = rv
		}
		e = &entry{provider: name, ref: cp, mu: newCtxMutex()}
		b.entries[k] = e
	}
	return e
}

// Get reads a secret using the safe's default policy.
func (b *Broker) Get(ctx context.Context, name string, ref provider.Ref) (map[string]string, error) {
	return b.GetWith(ctx, name, ref, b.defaults[name])
}

// GetWith reads a secret under the given policy and returns a private copy of its
// fields. Any safe-side hold (a Password Safe request) is released before returning.
func (b *Broker) GetWith(ctx context.Context, name string, ref provider.Ref, pol Policy) (map[string]string, error) {
	p, ok := b.providers[name]
	if !ok {
		return nil, fmt.Errorf("unknown safe %q", name)
	}
	e := b.entryFor(name, ref)
	// Holding the entry for the whole fetch also dedupes concurrent fetches (and lease generation) of
	// one secret. A caller waiting its turn leaves when its own context ends, so a hung Safe cannot
	// hold everyone else past their deadlines.
	if err := e.mu.LockCtx(ctx); err != nil {
		return nil, err
	}
	defer e.mu.Unlock()
	now := time.Now()

	if e.fields != nil && !e.hardExpiry.IsZero() && !now.Before(e.hardExpiry) {
		e.dropLocked() // the lease ran out
	}
	if e.fields != nil {
		age := now.Sub(e.fetched)
		fresh := (pol.TTL > 0 && age < pol.TTL) || (pol.TTL <= 0 && !e.hardExpiry.IsZero())
		if fresh {
			e.hits++
			b.t.hits.Add(1)
			b.maybeRefreshAhead(e, p, ref, pol, now)
			return clone(e.fields), nil
		}
		// Past this consumer's TTL. If the safe can say "unchanged" cheaply, skip the re-read.
		if pol.TTL > 0 && pol.Conditional && e.marker != "" {
			if rv, ok := p.(provider.Revalidator); ok {
				if unchanged, err := rv.Revalidate(ctx, ref, e.marker); err == nil && unchanged {
					e.fetched = now
					e.revalidated++
					b.t.revalidated.Add(1)
					return clone(e.fields), nil
				}
			}
		}
	}

	if pol.NegativeTTL > 0 && e.negErr != nil && now.Sub(e.negAt) < pol.NegativeTTL {
		b.t.negative.Add(1)
		return nil, e.negErr // the safe said "not found" a moment ago: do not ask again yet
	}
	canStale := e.fields != nil && pol.TTL > 0 && pol.StaleIfError > 0 && now.Sub(e.fetched) < pol.TTL+pol.StaleIfError
	if canStale && now.Before(e.retryAt) {
		return b.serveStale(ctx, e, now), nil // the safe failed a moment ago: do not ask again yet
	}
	b.t.misses.Add(1)
	s, err := p.Get(ctx, ref)
	if err != nil {
		b.t.errors.Add(1)
		if pol.NegativeTTL > 0 && errors.Is(err, provider.ErrNotFound) {
			e.negAt, e.negErr = now, err
		}
		if canStale && staleable(err) {
			e.retryAt = now.Add(retryAfterFailure)
			return b.serveStale(ctx, e, now), nil
		}
		return nil, err
	}
	e.retryAt, e.negAt, e.negErr = time.Time{}, time.Time{}, nil
	out := clone(s.Fields)
	if s.Release != nil {
		if err := s.Release(context.WithoutCancel(ctx)); err != nil {
			s.Zero()
			b.t.errors.Add(1)
			return nil, fmt.Errorf("release: %w", err)
		}
	}
	// Cache it for consumers that allow it, or when the safe says it is a reusable lease.
	if pol.TTL > 0 || !s.CacheUntil.IsZero() {
		if e.fields != nil {
			e.dropLocked() // replaced: zero the old value and revoke its lease
		}
		e.fields, e.fetched, e.marker = clone(out), now, s.ChangeMarker
		e.hardExpiry, e.revoke = s.CacheUntil, s.Revoke
		e.refetched++
		b.t.refetched.Add(1)
		s.Fields = nil // the cache owns its own copy
		return out, nil
	}
	// Not cacheable: hand the value out and let any lease expire on its own (revoking it
	// here would kill the credential before the caller can use it).
	s.Zero()
	return out, nil
}

// serveStale returns the cached value past its TTL. The caller holds e.mu.
func (b *Broker) serveStale(ctx context.Context, e *entry, now time.Time) map[string]string {
	e.stale++
	b.t.stale.Add(1)
	note(ctx, now.Sub(e.fetched))
	return clone(e.fields)
}

// maybeRefreshAhead starts a background refresh when a hit is close to expiry. The
// caller holds e.mu.
func (b *Broker) maybeRefreshAhead(e *entry, p provider.Provider, ref provider.Ref, pol Policy, now time.Time) {
	if pol.RefreshAhead <= 0 || e.refreshing {
		return
	}
	remaining := time.Duration(1<<62 - 1)
	if pol.TTL > 0 {
		remaining = pol.TTL - now.Sub(e.fetched)
	}
	if !e.hardExpiry.IsZero() {
		if r := e.hardExpiry.Sub(now); r < remaining {
			remaining = r
		}
	}
	if remaining > pol.RefreshAhead {
		return
	}
	e.refreshing = true
	b.wg.Add(1)
	go b.refreshAhead(e, p, ref, pol)
}

// refreshAhead refreshes one entry without holding its lock during network calls, so
// readers keep being served the still-valid value meanwhile.
func (b *Broker) refreshAhead(e *entry, p provider.Provider, ref provider.Ref, pol Policy) {
	defer b.wg.Done()
	finish := func() { e.mu.Lock(); e.refreshing = false; e.mu.Unlock() }
	ctx, cancel := context.WithTimeout(b.bg, 30*time.Second)
	defer cancel()

	e.mu.Lock()
	marker := e.marker
	e.mu.Unlock()
	if pol.Conditional && marker != "" {
		if rv, ok := p.(provider.Revalidator); ok {
			if unchanged, err := revalidateSafely(ctx, rv, ref, marker); err == nil && unchanged {
				e.mu.Lock()
				if !e.dead && e.fields != nil {
					e.fetched = time.Now()
					e.ahead++
					b.t.ahead.Add(1)
				}
				e.refreshing = false
				e.mu.Unlock()
				return
			}
		}
	}
	s, err := getSafely(ctx, p, ref)
	if err != nil { // keep serving the current value until it expires; the next miss retries
		b.t.errors.Add(1)
		finish()
		return
	}
	if s.Release != nil {
		if err := s.Release(context.WithoutCancel(ctx)); err != nil {
			s.Zero()
			b.t.errors.Add(1)
			finish()
			return
		}
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	e.refreshing = false
	if e.dead { // cleared while we were fetching: discard rather than resurrect it
		s.Zero()
		if s.Revoke != nil {
			_ = s.Revoke(context.WithoutCancel(ctx))
		}
		return
	}
	oldRevoke := e.revoke
	zero(e.fields)
	e.fields, e.fetched, e.marker = clone(s.Fields), time.Now(), s.ChangeMarker
	e.hardExpiry, e.revoke = s.CacheUntil, s.Revoke
	e.ahead++
	b.t.ahead.Add(1)
	s.Fields = nil
	if oldRevoke != nil {
		_ = oldRevoke(context.WithoutCancel(ctx))
	}
}

// EntryInfo describes one cached secret. It never contains values.
type EntryInfo struct {
	Safe        string            `json:"safe"`
	Ref         map[string]string `json:"ref"`
	AgeSeconds  int               `json:"age_seconds"`
	Hits        int64             `json:"hits"`
	Revalidated int64             `json:"revalidated"`
	Refetched   int64             `json:"refetched"`
	Ahead       int64             `json:"refreshed_ahead"`
	Stale       int64             `json:"served_stale"`
	Conditional bool              `json:"has_change_marker"`
	LeaseSecs   int               `json:"lease_expires_in_seconds,omitempty"`
}

// Snapshot is the cache's state for the console.
type Snapshot struct {
	Entries     []EntryInfo `json:"entries"`
	Hits        int64       `json:"hits"`
	Misses      int64       `json:"misses"`
	Revalidated int64       `json:"revalidated"`
	Refetched   int64       `json:"refetched"`
	Ahead       int64       `json:"refreshed_ahead"`
	Errors      int64       `json:"errors"`
	Stale       int64       `json:"served_stale"`
	Negative    int64       `json:"served_not_found"`
}

// Stats returns counters and a value-free listing of cached entries.
func (b *Broker) Stats() Snapshot {
	s := Snapshot{Entries: []EntryInfo{}, Hits: b.t.hits.Load(), Misses: b.t.misses.Load(), Revalidated: b.t.revalidated.Load(),
		Refetched: b.t.refetched.Load(), Ahead: b.t.ahead.Load(), Errors: b.t.errors.Load(), Stale: b.t.stale.Load(), Negative: b.t.negative.Load()}
	b.mu.Lock()
	es := make([]*entry, 0, len(b.entries))
	for _, e := range b.entries {
		es = append(es, e)
	}
	b.mu.Unlock()
	now := time.Now()
	for _, e := range es {
		e.mu.Lock()
		if e.fields != nil {
			info := EntryInfo{Safe: e.provider, Ref: map[string]string(e.ref), AgeSeconds: int(now.Sub(e.fetched).Seconds()),
				Hits: e.hits, Revalidated: e.revalidated, Refetched: e.refetched, Ahead: e.ahead, Stale: e.stale, Conditional: e.marker != ""}
			if !e.hardExpiry.IsZero() {
				info.LeaseSecs = int(e.hardExpiry.Sub(now).Seconds())
			}
			s.Entries = append(s.Entries, info)
		}
		e.mu.Unlock()
	}
	sort.Slice(s.Entries, func(i, j int) bool {
		if s.Entries[i].Safe != s.Entries[j].Safe {
			return s.Entries[i].Safe < s.Entries[j].Safe
		}
		return fmt.Sprint(s.Entries[i].Ref) < fmt.Sprint(s.Entries[j].Ref)
	})
	return s
}

// Clear drops every cached value for a safe (all safes if name is empty), zeroing it and
// revoking any leases. It returns how many entries had a value.
func (b *Broker) Clear(name string) int {
	b.mu.Lock()
	var victims []*entry
	for k, e := range b.entries {
		if name == "" || e.provider == name {
			victims = append(victims, e)
			delete(b.entries, k)
		}
	}
	b.mu.Unlock()
	n := 0
	for _, e := range victims {
		e.mu.Lock()
		e.dead = true
		if e.fields != nil {
			n++
		}
		e.dropLocked()
		e.mu.Unlock()
	}
	return n
}

// Revoke drops the cached value of one secret, zeroing it and revoking its lease if it has one.
// It reports whether there was a value. The next request for the secret fetches a fresh one.
func (b *Broker) Revoke(name string, ref provider.Ref) bool {
	k := key(name, ref)
	b.mu.Lock()
	e := b.entries[k]
	delete(b.entries, k)
	b.mu.Unlock()
	if e == nil {
		return false
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	e.dead = true
	had := e.fields != nil
	e.dropLocked()
	return had
}

// Adopt moves cached entries from a previous broker into this one for safes whose
// definition did not change, so saving a config change in the console does not throw
// away warm caches (and, for Password Safe, force new check-outs). Entries for other
// safes stay with old and are dropped when old is closed.
func (b *Broker) Adopt(old *Broker, keep func(safe string) bool) {
	// Totals always carry over, so the exported counters stay monotonic across reloads.
	b.t.hits.Add(old.t.hits.Load())
	b.t.misses.Add(old.t.misses.Load())
	b.t.revalidated.Add(old.t.revalidated.Load())
	b.t.refetched.Add(old.t.refetched.Load())
	b.t.ahead.Add(old.t.ahead.Load())
	b.t.errors.Add(old.t.errors.Load())
	b.t.stale.Add(old.t.stale.Load())
	b.t.negative.Add(old.t.negative.Load())
	old.mu.Lock()
	moved := map[string]*entry{}
	for k, e := range old.entries {
		if keep(e.provider) {
			moved[k] = e
			delete(old.entries, k)
		}
	}
	old.mu.Unlock()
	b.mu.Lock()
	for k, e := range moved {
		b.entries[k] = e
	}
	b.mu.Unlock()
}

// Close stops background refreshes, zeroes the cache and revokes outstanding leases.
func (b *Broker) Close() {
	b.cancel()
	done := make(chan struct{})
	go func() { b.wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
	}
	b.Clear("")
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

// A provider that panics in the background refresh must not take the whole gateway down (nothing else
// would recover it) or leave the entry marked as refreshing forever; it counts as a failed refresh.
func getSafely(ctx context.Context, p provider.Provider, ref provider.Ref) (s *provider.Secret, err error) {
	defer func() {
		if r := recover(); r != nil {
			s, err = nil, fmt.Errorf("provider panicked: %v", r)
		}
	}()
	return p.Get(ctx, ref)
}

func revalidateSafely(ctx context.Context, rv provider.Revalidator, ref provider.Ref, marker string) (unchanged bool, err error) {
	defer func() {
		if r := recover(); r != nil {
			unchanged, err = false, fmt.Errorf("provider panicked: %v", r)
		}
	}()
	return rv.Revalidate(ctx, ref, marker)
}
