package broker_test

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Weaverlab-xyz/Credential-Gateway/internal/broker"
	"github.com/Weaverlab-xyz/Credential-Gateway/internal/provider"
)

// fake is a safe whose behavior the tests control.
type fake struct {
	name                  string
	gens, revoked, revals atomic.Int32

	mu       sync.Mutex
	value    string        // the password the next Get returns
	marker   string        // change marker reported with it
	changed  bool          // what Revalidate answers (false = unchanged)
	revalErr error         // Revalidate failure
	getErr   error         // Get failure
	delay    time.Duration // Get latency
	leaseFor time.Duration // 0 = not a lease
}

func newFake() *fake { return &fake{name: "f", value: "v1", marker: "m1"} }

func (f *fake) Name() string { return f.name }
func (f *fake) Type() string { return "fake" }

func (f *fake) set(fn func(*fake)) { f.mu.Lock(); fn(f); f.mu.Unlock() }

func (f *fake) Get(_ context.Context, _ provider.Ref) (*provider.Secret, error) {
	f.mu.Lock()
	value, marker, getErr, delay, lease := f.value, f.marker, f.getErr, f.delay, f.leaseFor
	f.mu.Unlock()
	if delay > 0 {
		time.Sleep(delay)
	}
	if getErr != nil {
		return nil, getErr
	}
	f.gens.Add(1)
	s := &provider.Secret{Fields: map[string]string{"password": "pw-" + value}, ChangeMarker: marker, Release: provider.NopRelease,
		Revoke: func(context.Context) error { f.revoked.Add(1); return nil }}
	if lease > 0 {
		s.CacheUntil = time.Now().Add(lease)
	}
	return s, nil
}

func (f *fake) Revalidate(_ context.Context, _ provider.Ref, marker string) (bool, error) {
	f.revals.Add(1)
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.revalErr != nil {
		return false, f.revalErr
	}
	return !f.changed && marker == f.marker, nil
}

var ref = provider.Ref{"x": "y"}

func get(t *testing.T, b *broker.Broker, pol broker.Policy) string {
	t.Helper()
	m, err := b.GetWith(context.Background(), "f", ref, pol)
	if err != nil {
		t.Fatal(err)
	}
	return m["password"]
}

func newBroker(f *fake) *broker.Broker {
	b := broker.New()
	b.Add(f, broker.Policy{})
	return b
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	for i := 0; i < 300; i++ {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

func TestTTLCachesAndNoPolicyDoesNot(t *testing.T) {
	f := newFake()
	b := newBroker(f)
	defer b.Close()
	for i := 0; i < 5; i++ {
		get(t, b, broker.Policy{TTL: time.Minute})
	}
	if f.gens.Load() != 1 {
		t.Fatalf("a TTL should cache: %d fetches for 5 calls", f.gens.Load())
	}
	f2 := newFake()
	b2 := newBroker(f2)
	defer b2.Close()
	for i := 0; i < 3; i++ {
		get(t, b2, broker.Policy{})
	}
	if f2.gens.Load() != 3 {
		t.Fatalf("no TTL must never cache: %d fetches for 3 calls", f2.gens.Load())
	}
}

func TestEachConsumerJudgesFreshnessByItsOwnPolicy(t *testing.T) {
	f := newFake()
	b := newBroker(f)
	defer b.Close()
	long, short := broker.Policy{TTL: time.Minute}, broker.Policy{TTL: 30 * time.Millisecond}

	get(t, b, long) // a long-lived consumer fetches and caches
	time.Sleep(60 * time.Millisecond)

	f.set(func(f *fake) { f.value, f.marker = "v2", "m2" })
	if got := get(t, b, short); got != "pw-v2" {
		t.Fatalf("a short-TTL consumer must not receive a value older than its TTL, got %q", got)
	}
	if got := get(t, b, long); got != "pw-v2" {
		t.Fatalf("the long consumer should now share the refreshed copy, got %q", got)
	}

	// A consumer with no caching neither reads nor writes the cache.
	before := f.gens.Load()
	f.set(func(f *fake) { f.value = "v3" })
	if got := get(t, b, broker.Policy{}); got != "pw-v3" {
		t.Fatalf("an uncached consumer must always see the safe's current value, got %q", got)
	}
	if f.gens.Load() != before+1 {
		t.Fatal("an uncached read should hit the safe")
	}
	if got := get(t, b, long); got != "pw-v2" {
		t.Fatalf("an uncached consumer must not overwrite the shared cache, got %q", got)
	}
}

func TestConditionalRevalidationSkipsTheRefetch(t *testing.T) {
	f := newFake()
	b := newBroker(f)
	defer b.Close()
	pol := broker.Policy{TTL: 30 * time.Millisecond, Conditional: true}
	get(t, b, pol)
	time.Sleep(60 * time.Millisecond)

	if got := get(t, b, pol); got != "pw-v1" {
		t.Fatal(got)
	}
	if f.gens.Load() != 1 || f.revals.Load() != 1 {
		t.Fatalf("an unchanged marker must not cause a fetch: fetches=%d revalidations=%d", f.gens.Load(), f.revals.Load())
	}
	if s := b.Stats(); s.Revalidated != 1 {
		t.Fatalf("stats should count the revalidation: %+v", s)
	}
	// revalidation renews the entry for another TTL
	get(t, b, pol)
	if f.revals.Load() != 1 {
		t.Fatal("a revalidated entry should be fresh again for a full TTL")
	}

	// changed in the safe: the marker differs, so a full fetch returns the new value
	time.Sleep(60 * time.Millisecond)
	f.set(func(f *fake) { f.value, f.marker, f.changed = "v2", "m2", true })
	if got := get(t, b, pol); got != "pw-v2" {
		t.Fatalf("a changed marker must trigger a full fetch, got %q", got)
	}
	if f.gens.Load() != 2 {
		t.Fatalf("fetches = %d", f.gens.Load())
	}
}

func TestRevalidationFallsBackToAFullFetchWhenUnsureOrOff(t *testing.T) {
	// error while revalidating -> full fetch
	f := newFake()
	b := newBroker(f)
	defer b.Close()
	pol := broker.Policy{TTL: 20 * time.Millisecond, Conditional: true}
	get(t, b, pol)
	time.Sleep(40 * time.Millisecond)
	f.set(func(f *fake) { f.revalErr = errors.New("safe unreachable"); f.value = "v2" })
	if got := get(t, b, pol); got != "pw-v2" {
		t.Fatalf("a failed revalidation must fall back to a real fetch, got %q", got)
	}

	// conditional off -> always a full fetch after the TTL
	f2 := newFake()
	b2 := newBroker(f2)
	defer b2.Close()
	off := broker.Policy{TTL: 20 * time.Millisecond, Conditional: false}
	get(t, b2, off)
	time.Sleep(40 * time.Millisecond)
	get(t, b2, off)
	if f2.gens.Load() != 2 || f2.revals.Load() != 0 {
		t.Fatalf("conditional=false should never revalidate: fetches=%d revalidations=%d", f2.gens.Load(), f2.revals.Load())
	}
}

func TestMissingMarkerNeverRevalidates(t *testing.T) {
	f := newFake()
	f.set(func(f *fake) { f.marker = "" })
	b := newBroker(f)
	defer b.Close()
	pol := broker.Policy{TTL: 20 * time.Millisecond, Conditional: true}
	get(t, b, pol)
	time.Sleep(40 * time.Millisecond)
	get(t, b, pol)
	if f.revals.Load() != 0 || f.gens.Load() != 2 {
		t.Fatalf("with no change marker the broker cannot know the value is current: fetches=%d revals=%d", f.gens.Load(), f.revals.Load())
	}
}

func TestRefreshAheadRefreshesInTheBackground(t *testing.T) {
	f := newFake()
	b := newBroker(f)
	defer b.Close()
	pol := broker.Policy{TTL: 600 * time.Millisecond, RefreshAhead: 500 * time.Millisecond}
	get(t, b, pol)
	time.Sleep(150 * time.Millisecond) // 450ms left, inside the refresh-ahead window
	f.set(func(f *fake) { f.value, f.marker = "v2", "m2" })

	start := time.Now()
	if got := get(t, b, pol); got != "pw-v1" {
		t.Fatalf("the caller must still be served the cached value immediately, got %q", got)
	}
	if time.Since(start) > 100*time.Millisecond {
		t.Fatal("refresh-ahead must not make the caller wait")
	}
	waitFor(t, "the background refresh", func() bool { return f.gens.Load() == 2 })
	waitFor(t, "the new value to land", func() bool {
		m, _ := b.GetWith(context.Background(), "f", ref, broker.Policy{TTL: time.Minute})
		return m["password"] == "pw-v2"
	})
	if s := b.Stats(); s.Ahead < 1 {
		t.Fatalf("stats should count the background refresh: %+v", s)
	}
}

func TestRefreshAheadDoesNotBlockReadersAndRunsOnce(t *testing.T) {
	f := newFake()
	b := newBroker(f)
	defer b.Close()
	pol := broker.Policy{TTL: 600 * time.Millisecond, RefreshAhead: 590 * time.Millisecond}
	get(t, b, pol)
	time.Sleep(40 * time.Millisecond)                                         // let the entry age into the refresh-ahead window
	f.set(func(f *fake) { f.delay = 400 * time.Millisecond; f.value = "v2" }) // a slow refresh
	get(t, b, pol)                                                            // starts it
	start := time.Now()
	for i := 0; i < 20; i++ {
		if got := get(t, b, pol); got != "pw-v1" {
			t.Fatalf("readers keep the current value during a refresh, got %q", got)
		}
	}
	if time.Since(start) > 150*time.Millisecond {
		t.Fatalf("readers were blocked by the background refresh (%v)", time.Since(start))
	}
	waitFor(t, "the slow refresh", func() bool { return f.gens.Load() == 2 })
	time.Sleep(50 * time.Millisecond)
	if f.gens.Load() != 2 {
		t.Fatalf("one refresh at a time, got %d fetches", f.gens.Load())
	}
}

func TestRefreshAheadUsesRevalidationWhenItCan(t *testing.T) {
	f := newFake()
	b := newBroker(f)
	defer b.Close()
	pol := broker.Policy{TTL: 600 * time.Millisecond, RefreshAhead: 500 * time.Millisecond, Conditional: true}
	get(t, b, pol)
	time.Sleep(150 * time.Millisecond)
	get(t, b, pol) // triggers the background check
	waitFor(t, "background revalidation", func() bool { return f.revals.Load() == 1 })
	time.Sleep(50 * time.Millisecond)
	if f.gens.Load() != 1 {
		t.Fatalf("an unchanged marker should refresh the entry without re-reading the secret, fetches=%d", f.gens.Load())
	}
}

func TestClearZeroesRevokesAndDiscardsLateRefreshes(t *testing.T) {
	f := newFake()
	b := newBroker(f)
	defer b.Close()
	pol := broker.Policy{TTL: 600 * time.Millisecond, RefreshAhead: 590 * time.Millisecond}
	get(t, b, pol)
	time.Sleep(40 * time.Millisecond) // let the entry age into the refresh-ahead window
	f.set(func(f *fake) { f.delay = 200 * time.Millisecond })
	get(t, b, pol) // starts a slow background refresh

	if n := b.Clear("f"); n != 1 {
		t.Fatalf("Clear should report the entry it dropped, got %d", n)
	}
	if f.revoked.Load() != 1 {
		t.Fatalf("clearing must revoke the cached lease/secret: %d", f.revoked.Load())
	}
	waitFor(t, "the late refresh to finish", func() bool { return f.gens.Load() == 2 })
	time.Sleep(50 * time.Millisecond)
	if s := b.Stats(); len(s.Entries) != 0 {
		t.Fatalf("a refresh that finished after Clear must not resurrect the entry: %+v", s.Entries)
	}
	if f.revoked.Load() != 2 {
		t.Fatalf("the discarded late result must be revoked too: %d", f.revoked.Load())
	}
}

func TestClearOnlyAffectsTheNamedSafe(t *testing.T) {
	a, c := newFake(), newFake()
	c.name = "other"
	b := broker.New()
	defer b.Close()
	b.Add(a, broker.Policy{TTL: time.Minute})
	b.Add(c, broker.Policy{TTL: time.Minute})
	_, _ = b.Get(context.Background(), "f", ref)
	_, _ = b.Get(context.Background(), "other", ref)
	if n := b.Clear("other"); n != 1 {
		t.Fatalf("cleared %d", n)
	}
	if s := b.Stats(); len(s.Entries) != 1 || s.Entries[0].Safe != "f" {
		t.Fatalf("only the named safe should be cleared: %+v", s.Entries)
	}
	if n := b.Clear(""); n != 1 {
		t.Fatalf("an empty name clears everything, cleared %d", n)
	}
}

func TestAdoptKeepsWarmCachesAcrossAReload(t *testing.T) {
	f := newFake()
	b1 := broker.New()
	b1.Add(f, broker.Policy{TTL: time.Minute})
	_, _ = b1.Get(context.Background(), "f", ref)

	f2 := newFake()
	b2 := broker.New()
	defer b2.Close()
	b2.Add(f2, broker.Policy{TTL: time.Minute})
	b2.Adopt(b1, func(string) bool { return true })
	b1.Close() // the old broker shuts down: it must not drop or revoke what the new one now owns

	if f.revoked.Load() != 0 {
		t.Fatal("an adopted entry's lease must not be revoked when the old broker closes")
	}
	if got, _ := b2.Get(context.Background(), "f", ref); got["password"] != "pw-v1" || f2.gens.Load() != 0 {
		t.Fatalf("the new broker should serve the adopted value without fetching: %v fetches=%d", got, f2.gens.Load())
	}
}

func TestAdoptLeavesChangedSafesBehind(t *testing.T) {
	f := newFake()
	b1 := broker.New()
	b1.Add(f, broker.Policy{TTL: time.Minute})
	_, _ = b1.Get(context.Background(), "f", ref)
	b2 := broker.New()
	defer b2.Close()
	b2.Add(newFake(), broker.Policy{TTL: time.Minute})
	b2.Adopt(b1, func(string) bool { return false }) // the safe's definition changed
	b1.Close()
	if f.revoked.Load() != 1 {
		t.Fatal("entries not adopted must be dropped (and revoked) with the old broker")
	}
	if s := b2.Stats(); len(s.Entries) != 0 {
		t.Fatalf("nothing should have been adopted: %+v", s.Entries)
	}
}

func TestStatsNeverContainSecretValues(t *testing.T) {
	f := newFake()
	f.set(func(f *fake) { f.value = "TOP-SECRET-VALUE" })
	b := newBroker(f)
	defer b.Close()
	get(t, b, broker.Policy{TTL: time.Minute})
	raw, _ := json.Marshal(b.Stats())
	if strings.Contains(string(raw), "TOP-SECRET-VALUE") {
		t.Fatalf("the cache listing leaked a value: %s", raw)
	}
	if !strings.Contains(string(raw), `"safe":"f"`) {
		t.Fatalf("listing should identify the entry: %s", raw)
	}
}

func TestErrorsAreNotCachedAndAreCounted(t *testing.T) {
	f := newFake()
	f.set(func(f *fake) { f.getErr = errors.New("boom") })
	b := newBroker(f)
	defer b.Close()
	pol := broker.Policy{TTL: time.Minute}
	if _, err := b.GetWith(context.Background(), "f", ref, pol); err == nil {
		t.Fatal("expected an error")
	}
	f.set(func(f *fake) { f.getErr = nil })
	if got := get(t, b, pol); got != "pw-v1" {
		t.Fatalf("a failure must not be cached, got %q", got)
	}
	if s := b.Stats(); s.Errors != 1 {
		t.Fatalf("errors = %d", s.Errors)
	}
}

func TestConcurrentCallsShareOneFetch(t *testing.T) {
	f := newFake()
	f.set(func(f *fake) { f.delay = 50 * time.Millisecond })
	b := newBroker(f)
	defer b.Close()
	var wg sync.WaitGroup
	for i := 0; i < 30; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); get(t, b, broker.Policy{TTL: time.Minute}) }()
	}
	wg.Wait()
	if f.gens.Load() != 1 {
		t.Fatalf("30 concurrent callers should share one fetch, got %d", f.gens.Load())
	}
}

// ----- dynamic secrets (leases) keep their earlier behavior -----

func TestLeaseIsReusedWithoutAnyTTLAndRevokedOnClose(t *testing.T) {
	f := newFake()
	f.set(func(f *fake) { f.leaseFor = time.Minute })
	b := newBroker(f)
	for i := 0; i < 5; i++ {
		get(t, b, broker.Policy{}) // no TTL, but the safe says this is a reusable lease
	}
	if f.gens.Load() != 1 || f.revoked.Load() != 0 {
		t.Fatalf("one lease should serve five calls and stay alive: fetches=%d revoked=%d", f.gens.Load(), f.revoked.Load())
	}
	b.Close()
	if f.revoked.Load() != 1 {
		t.Fatalf("the lease must be revoked on close: %d", f.revoked.Load())
	}
}

func TestExpiredLeaseIsRegeneratedAndOldRevoked(t *testing.T) {
	f := newFake()
	f.set(func(f *fake) { f.leaseFor = 60 * time.Millisecond })
	b := newBroker(f)
	defer b.Close()
	get(t, b, broker.Policy{})
	time.Sleep(120 * time.Millisecond)
	get(t, b, broker.Policy{})
	if f.gens.Load() != 2 || f.revoked.Load() != 1 {
		t.Fatalf("fetches=%d revoked=%d", f.gens.Load(), f.revoked.Load())
	}
}

func TestUncacheableSecretIsNotRevokedEarly(t *testing.T) {
	f := newFake()
	b := newBroker(f)
	defer b.Close()
	get(t, b, broker.Policy{})
	get(t, b, broker.Policy{})
	if f.gens.Load() != 2 || f.revoked.Load() != 0 {
		t.Fatalf("revoking what was just handed out would break the caller: fetches=%d revoked=%d", f.gens.Load(), f.revoked.Load())
	}
}

func TestLeaseRefreshAheadAvoidsAnExpiryStall(t *testing.T) {
	f := newFake()
	f.set(func(f *fake) { f.leaseFor = 400 * time.Millisecond })
	b := newBroker(f)
	defer b.Close()
	pol := broker.Policy{RefreshAhead: 300 * time.Millisecond}
	get(t, b, pol)
	time.Sleep(150 * time.Millisecond) // inside the window before the lease ends
	get(t, b, pol)
	waitFor(t, "the new lease", func() bool { return f.gens.Load() == 2 })
	waitFor(t, "the old lease to be revoked", func() bool { return f.revoked.Load() == 1 })
}

func TestUnknownSafe(t *testing.T) {
	b := broker.New()
	defer b.Close()
	if _, err := b.Get(context.Background(), "nope", ref); err == nil {
		t.Fatal("expected an error for an unknown safe")
	}
}

func TestRevokeDropsOneSecretAndItsLease(t *testing.T) {
	f := newFake()
	f.set(func(f *fake) { f.leaseFor = time.Hour })
	b := newBroker(f)
	defer b.Close()
	get(t, b, broker.Policy{TTL: time.Minute})
	get(t, b, broker.Policy{TTL: time.Minute})
	if f.gens.Load() != 1 {
		t.Fatalf("setup: expected one generation, got %d", f.gens.Load())
	}
	if !b.Revoke("f", ref) {
		t.Fatal("there was a value to revoke")
	}
	if f.revoked.Load() != 1 {
		t.Fatalf("revoking must revoke the lease at the safe: %d", f.revoked.Load())
	}
	get(t, b, broker.Policy{TTL: time.Minute})
	if f.gens.Load() != 2 {
		t.Fatalf("after a revoke the next request must fetch a fresh value: %d", f.gens.Load())
	}
	if b.Revoke("f", provider.Ref{"other": "x"}) {
		t.Fatal("revoking something never fetched has nothing to drop")
	}
}

func TestStaleIfErrorServesAnOldValueWhileTheSafeIsDown(t *testing.T) {
	f := newFake()
	b := newBroker(f)
	pol := broker.Policy{TTL: 50 * time.Millisecond, StaleIfError: 2 * time.Second}
	if got := get(t, b, pol); got != "pw-v1" {
		t.Fatal(got)
	}
	time.Sleep(80 * time.Millisecond) // past the TTL
	f.set(func(f *fake) { f.getErr = errors.New("connection refused") })
	ctx, served := broker.WithServed(context.Background())
	m, err := b.GetWith(ctx, "f", ref, pol)
	if err != nil || m["password"] != "pw-v1" {
		t.Fatalf("an outage should be covered by the stale value: %v %v", m, err)
	}
	if !served.Stale || served.Age < 50*time.Millisecond {
		t.Fatalf("the caller must be told the value was stale: %+v", served)
	}
	if b.Stats().Stale != 1 {
		t.Fatalf("stale count: %+v", b.Stats())
	}
	// the Safe is left alone for a moment instead of being asked again by every request
	before := f.gens.Load()
	for i := 0; i < 5; i++ {
		get(t, b, pol)
	}
	if f.gens.Load() != before {
		t.Fatal("a failing safe must not be called on every request")
	}
	if b.Stats().Entries[0].Stale < 2 {
		t.Fatal("per-entry stale count should grow")
	}
}

func TestStaleIfErrorNeverCoversGoneOrDeniedOrOutOfWindow(t *testing.T) {
	for name, tc := range map[string]struct {
		err    error
		window time.Duration
		wait   time.Duration
	}{
		"not found":             {provider.ErrNotFound, time.Hour, 80 * time.Millisecond},
		"forbidden":             {provider.ErrForbidden, time.Hour, 80 * time.Millisecond},
		"login failed":          {provider.ErrUnauthorized, time.Hour, 80 * time.Millisecond},
		"past the stale window": {errors.New("down"), 20 * time.Millisecond, 200 * time.Millisecond},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFake()
			b := newBroker(f)
			pol := broker.Policy{TTL: 50 * time.Millisecond, StaleIfError: tc.window}
			get(t, b, pol)
			time.Sleep(tc.wait)
			f.set(func(f *fake) { f.getErr = tc.err })
			if _, err := b.GetWith(context.Background(), "f", ref, pol); err == nil {
				t.Fatal("the error must reach the caller")
			}
		})
	}
}

func TestStaleIfErrorIsOffByDefaultAndRateLimitCounts(t *testing.T) {
	f := newFake()
	b := newBroker(f)
	off := broker.Policy{TTL: 50 * time.Millisecond}
	get(t, b, off)
	time.Sleep(80 * time.Millisecond)
	f.set(func(f *fake) { f.getErr = errors.New("down") })
	if _, err := b.GetWith(context.Background(), "f", ref, off); err == nil {
		t.Fatal("without stale_if_error an outage must fail")
	}
	// rate limiting is an outage for this purpose
	f2 := newFake()
	b2 := newBroker(f2)
	on := broker.Policy{TTL: 50 * time.Millisecond, StaleIfError: time.Second}
	get(t, b2, on)
	time.Sleep(80 * time.Millisecond)
	f2.set(func(f *fake) { f.getErr = &provider.RateLimitError{RetryAfter: time.Second} })
	if m, err := b2.GetWith(context.Background(), "f", ref, on); err != nil || m["password"] != "pw-v1" {
		t.Fatalf("a 429 should be covered: %v %v", m, err)
	}
}

func TestStaleIfErrorRecoversWhenTheSafeComesBack(t *testing.T) {
	f := newFake()
	b := newBroker(f)
	pol := broker.Policy{TTL: 50 * time.Millisecond, StaleIfError: time.Minute}
	get(t, b, pol)
	time.Sleep(80 * time.Millisecond)
	f.set(func(f *fake) { f.getErr = errors.New("down") })
	get(t, b, pol) // stale
	f.set(func(f *fake) { f.getErr = nil; f.value = "v2"; f.marker = "m2"; f.changed = true })
	time.Sleep(5100 * time.Millisecond) // past the retry pause
	if got := get(t, b, pol); got != "pw-v2" {
		t.Fatalf("once the safe is back the fresh value must be used, got %s", got)
	}
}

func TestNegativeTTLRemembersNotFoundAndNothingElse(t *testing.T) {
	f := newFake()
	f.set(func(f *fake) { f.getErr = provider.ErrNotFound })
	b := newBroker(f)
	pol := broker.Policy{TTL: time.Minute, NegativeTTL: 200 * time.Millisecond}
	var calls atomic.Int32
	// count Get calls through the fake: gens only counts successes, so use a failing probe
	for i := 0; i < 4; i++ {
		if _, err := b.GetWith(context.Background(), "f", ref, pol); !errors.Is(err, provider.ErrNotFound) {
			t.Fatalf("want not found, got %v", err)
		}
		calls.Add(1)
	}
	if b.Stats().Errors != 1 {
		t.Fatalf("the safe should have been asked once, errors=%d", b.Stats().Errors)
	}
	if b.Stats().Negative != 3 {
		t.Fatalf("three answers should come from the remembered result: %+v", b.Stats())
	}
	// once the secret exists and the memory has expired, it is found
	f.set(func(f *fake) { f.getErr = nil })
	time.Sleep(250 * time.Millisecond)
	if got := get(t, b, pol); got != "pw-v1" {
		t.Fatalf("after the window the safe is asked again: %s", got)
	}
}

func TestNegativeTTLIsOffByDefaultAndIgnoresForbidden(t *testing.T) {
	f := newFake()
	f.set(func(f *fake) { f.getErr = provider.ErrNotFound })
	b := newBroker(f)
	for i := 0; i < 3; i++ {
		_, _ = b.GetWith(context.Background(), "f", ref, broker.Policy{TTL: time.Minute})
	}
	if b.Stats().Errors != 3 {
		t.Fatalf("without negative_ttl every request asks the safe: %d", b.Stats().Errors)
	}
	f.set(func(f *fake) { f.getErr = provider.ErrForbidden })
	pol := broker.Policy{TTL: time.Minute, NegativeTTL: time.Minute}
	before := b.Stats().Errors
	for i := 0; i < 3; i++ {
		_, _ = b.GetWith(context.Background(), "f", ref, pol)
	}
	if b.Stats().Errors-before != 3 {
		t.Fatal("forbidden must never be remembered")
	}
}
