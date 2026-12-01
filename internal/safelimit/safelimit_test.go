package safelimit_test

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Weaverlab-xyz/Credential-Gateway/internal/provider"
	"github.com/Weaverlab-xyz/Credential-Gateway/internal/safelimit"
)

// inner is a Safe whose answers the tests script.
type inner struct {
	calls, revals atomic.Int32
	mu            sync.Mutex
	script        []error // consumed one per Get; empty = success
}

func (i *inner) Name() string { return "s" }
func (i *inner) Type() string { return "fake" }
func (i *inner) next() error {
	i.mu.Lock()
	defer i.mu.Unlock()
	if len(i.script) == 0 {
		return nil
	}
	e := i.script[0]
	i.script = i.script[1:]
	return e
}
func (i *inner) Get(context.Context, provider.Ref) (*provider.Secret, error) {
	i.calls.Add(1)
	if err := i.next(); err != nil {
		return nil, err
	}
	return &provider.Secret{Fields: map[string]string{"password": "pw"}, Release: provider.NopRelease}, nil
}
func (i *inner) Revalidate(context.Context, provider.Ref, string) (bool, error) {
	i.revals.Add(1)
	return true, nil
}
func (i *inner) Ping(context.Context) error { return nil }

// plain implements only provider.Provider.
type plain struct{}

func (plain) Name() string { return "p" }
func (plain) Type() string { return "fake" }
func (plain) Get(context.Context, provider.Ref) (*provider.Secret, error) {
	return &provider.Secret{Fields: map[string]string{}, Release: provider.NopRelease}, nil
}

var ref = provider.Ref{"x": "y"}

func rl(t *testing.T, err error) *provider.RateLimitError {
	t.Helper()
	var e *provider.RateLimitError
	if !errors.As(err, &e) {
		t.Fatalf("want a *provider.RateLimitError, got %v", err)
	}
	if !errors.Is(err, provider.ErrRateLimited) {
		t.Fatal("a RateLimitError must match provider.ErrRateLimited")
	}
	return e
}

func TestWithNoBudgetItIsAPassThrough(t *testing.T) {
	in := &inner{}
	w := safelimit.Wrap(in, safelimit.Options{})
	for i := 0; i < 50; i++ {
		if _, err := w.Get(context.Background(), ref); err != nil {
			t.Fatal(err)
		}
	}
	if in.calls.Load() != 50 || w.Stats().Waited != 0 || w.Stats().Throttled != 0 {
		t.Fatalf("calls=%d stats=%+v", in.calls.Load(), w.Stats())
	}
}

func TestOptionalInterfacesPassThroughOrAreSafe(t *testing.T) {
	in := &inner{}
	w := safelimit.Wrap(in, safelimit.Options{})
	if ok, err := w.Revalidate(context.Background(), ref, "m"); err != nil || !ok || in.revals.Load() != 1 {
		t.Fatalf("revalidate should reach the inner safe: %v %v %d", ok, err, in.revals.Load())
	}
	if err := w.Ping(context.Background()); err != nil {
		t.Fatal(err)
	}
	// An inner safe that cannot revalidate must report "not unchanged" (so the broker re-reads), not an error.
	pw := safelimit.Wrap(plain{}, safelimit.Options{})
	if ok, err := pw.Revalidate(context.Background(), ref, "m"); ok || err != nil {
		t.Fatalf("a safe without revalidation must answer (false, nil), got %v %v", ok, err)
	}
	if pw.Ping(context.Background()) == nil {
		t.Fatal("a safe without Ping cannot be tested")
	}
	if w.Name() != "s" || w.Type() != "fake" || w.Unwrap() != provider.Provider(in) {
		t.Fatal("identity should be delegated")
	}
}

func TestBudgetShapesTraffic(t *testing.T) {
	in := &inner{}
	w := safelimit.Wrap(in, safelimit.Options{RPS: 20, Burst: 1, MaxQueue: time.Second})
	start := time.Now()
	for i := 0; i < 4; i++ { // burst of 1, then three at 20/s: at least ~150ms
		if _, err := w.Get(context.Background(), ref); err != nil {
			t.Fatal(err)
		}
	}
	if el := time.Since(start); el < 120*time.Millisecond {
		t.Fatalf("4 calls at 20/s with burst 1 finished in %v: the budget was not enforced", el)
	}
	if w.Stats().Waited < 2 {
		t.Fatalf("expected delayed operations to be counted: %+v", w.Stats())
	}
}

func TestFleetOfConcurrentCallersStaysUnderBudget(t *testing.T) {
	in := &inner{}
	w := safelimit.Wrap(in, safelimit.Options{RPS: 100, Burst: 5, MaxQueue: 5 * time.Second})
	var wg sync.WaitGroup
	start := time.Now()
	for i := 0; i < 25; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); _, _ = w.Get(context.Background(), ref) }()
	}
	wg.Wait()
	// 25 calls, 5 free from the burst, the other 20 at 100/s = at least ~200ms
	if el := time.Since(start); el < 150*time.Millisecond {
		t.Fatalf("25 concurrent calls took %v: more than the budget allows", el)
	}
}

func TestRefusesFastInsteadOfQueueingForever(t *testing.T) {
	in := &inner{}
	w := safelimit.Wrap(in, safelimit.Options{RPS: 1, Burst: 1, MaxQueue: 50 * time.Millisecond})
	if _, err := w.Get(context.Background(), ref); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	_, err := w.Get(context.Background(), ref)
	e := rl(t, err)
	if time.Since(start) > 100*time.Millisecond {
		t.Fatal("a refused operation must return immediately, not wait")
	}
	if e.RetryAfter < 500*time.Millisecond || e.RetryAfter > 1500*time.Millisecond {
		t.Fatalf("the client should be told roughly when budget returns (~1s), got %v", e.RetryAfter)
	}
	if in.calls.Load() != 1 {
		t.Fatal("a refused operation must not reach the safe")
	}
	if w.Stats().Throttled != 1 {
		t.Fatalf("stats: %+v", w.Stats())
	}
}

func TestRefusedOperationsGiveTheirBudgetBack(t *testing.T) {
	in := &inner{}
	w := safelimit.Wrap(in, safelimit.Options{RPS: 5, Burst: 1, MaxQueue: 10 * time.Millisecond})
	_, _ = w.Get(context.Background(), ref) // uses the burst
	for i := 0; i < 20; i++ {               // each of these is refused and must not push the next slot later
		_, _ = w.Get(context.Background(), ref)
	}
	time.Sleep(250 * time.Millisecond) // one token refills in 200ms
	if _, err := w.Get(context.Background(), ref); err != nil {
		t.Fatalf("refused attempts must not consume budget, but a call after a refill was refused: %v", err)
	}
}

func TestReadsAreWeightedByTheAPICallsTheyMake(t *testing.T) {
	in := &inner{}
	// a Password-Safe-like read costs 4 calls; 4 calls/s with a bucket of 4 allows one read per second
	w := safelimit.Wrap(in, safelimit.Options{RPS: 4, Burst: 4, GetWeight: 4, MaxQueue: 50 * time.Millisecond})
	if _, err := w.Get(context.Background(), ref); err != nil {
		t.Fatal(err)
	}
	if _, err := w.Get(context.Background(), ref); err == nil {
		t.Fatal("a second 4-call read inside a second must be refused: the bucket only holds one")
	}
	// a cheap revalidation (1 call) is still affordable soon, long before another full read
	time.Sleep(300 * time.Millisecond)
	if _, err := w.Revalidate(context.Background(), ref, "m"); err != nil {
		t.Fatalf("a 1-call revalidation should fit after 300ms at 4 calls/s: %v", err)
	}
}

func TestBurstIsRaisedToFitTheHeaviestOperation(t *testing.T) {
	in := &inner{}
	w := safelimit.Wrap(in, safelimit.Options{RPS: 100, Burst: 1, GetWeight: 4})
	if _, err := w.Get(context.Background(), ref); err != nil {
		t.Fatalf("a burst smaller than one operation would make every read impossible: %v", err)
	}
}

func TestA429PausesTheSafeAndTheOperationRetriesOnce(t *testing.T) {
	in := &inner{script: []error{&provider.RateLimitError{RetryAfter: 200 * time.Millisecond}}}
	w := safelimit.Wrap(in, safelimit.Options{MaxCooldownWait: time.Second, Jitter: -1})
	start := time.Now()
	if _, err := w.Get(context.Background(), ref); err != nil {
		t.Fatalf("a short Retry-After should be waited out inside the request: %v", err)
	}
	if el := time.Since(start); el < 150*time.Millisecond {
		t.Fatalf("the Safe asked for 200ms and we only waited %v", el)
	}
	if in.calls.Load() != 2 || w.Stats().Upstream429 != 1 {
		t.Fatalf("calls=%d stats=%+v", in.calls.Load(), w.Stats())
	}
}

func TestALongRetryAfterFailsFastAndShieldsTheSafe(t *testing.T) {
	in := &inner{script: []error{&provider.RateLimitError{RetryAfter: 10 * time.Second}}}
	w := safelimit.Wrap(in, safelimit.Options{MaxCooldownWait: 100 * time.Millisecond, Jitter: -1})
	start := time.Now()
	_, err := w.Get(context.Background(), ref)
	e := rl(t, err)
	if time.Since(start) > 200*time.Millisecond {
		t.Fatal("a 10s cooldown must not be slept through inside a request")
	}
	if e.RetryAfter < 9*time.Second || e.RetryAfter > 11*time.Second {
		t.Fatalf("the client must be told how long to back off, got %v", e.RetryAfter)
	}
	// While the cooldown lasts, further requests must not touch the Safe at all.
	for i := 0; i < 10; i++ {
		_, err := w.Get(context.Background(), ref)
		rl(t, err)
	}
	if in.calls.Load() != 1 {
		t.Fatalf("the gateway kept hitting a Safe that said stop: %d calls", in.calls.Load())
	}
	if st := w.Stats(); st.Cooldown < 8*time.Second || st.Throttled < 11 {
		t.Fatalf("stats: %+v", st)
	}
}

func TestCooldownJitterSpreadsReplicasApart(t *testing.T) {
	retry := 10 * time.Second
	for name, tc := range map[string]struct {
		rand     float64
		min, max time.Duration
	}{
		"no jitter drawn": {0, 10 * time.Second, 10*time.Second + 100*time.Millisecond},
		"maximum jitter":  {0.999, 11900 * time.Millisecond, 12100 * time.Millisecond},
		"halfway":         {0.5, 10900 * time.Millisecond, 11100 * time.Millisecond},
		"never below ask": {0, 10 * time.Second, 12100 * time.Millisecond},
	} {
		t.Run(name, func(t *testing.T) {
			in := &inner{script: []error{&provider.RateLimitError{RetryAfter: retry}}}
			w := safelimit.Wrap(in, safelimit.Options{MaxCooldownWait: time.Millisecond, Jitter: 0.2, Rand: func() float64 { return tc.rand }})
			_, err := w.Get(context.Background(), ref)
			e := rl(t, err)
			if e.RetryAfter < tc.min || e.RetryAfter > tc.max {
				t.Fatalf("with rand=%v the cooldown was %v, want within [%v, %v]", tc.rand, e.RetryAfter, tc.min, tc.max)
			}
		})
	}
}

func TestADefaultCooldownApplies(t *testing.T) {
	in := &inner{script: []error{&provider.RateLimitError{}}} // the Safe said 429 but not for how long
	w := safelimit.Wrap(in, safelimit.Options{MaxCooldownWait: time.Millisecond, DefaultRetryAfter: 3 * time.Second, Jitter: -1})
	_, err := w.Get(context.Background(), ref)
	if e := rl(t, err); e.RetryAfter < 2900*time.Millisecond || e.RetryAfter > 3100*time.Millisecond {
		t.Fatalf("expected the 3s default, got %v", e.RetryAfter)
	}
}

func TestNonRateLimitErrorsPassThroughUntouched(t *testing.T) {
	boom := errors.New("boom")
	in := &inner{script: []error{boom}}
	w := safelimit.Wrap(in, safelimit.Options{})
	if _, err := w.Get(context.Background(), ref); !errors.Is(err, boom) {
		t.Fatalf("got %v", err)
	}
	if w.Stats().Upstream429 != 0 || w.Stats().Cooldown != 0 {
		t.Fatalf("an ordinary error must not start a cooldown: %+v", w.Stats())
	}
}

func TestCancellationWhileWaitingReturnsPromptly(t *testing.T) {
	in := &inner{}
	w := safelimit.Wrap(in, safelimit.Options{RPS: 1, Burst: 1, MaxQueue: 5 * time.Second})
	_, _ = w.Get(context.Background(), ref)
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err := w.Get(ctx, ref)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("want the context error, got %v", err)
	}
	if time.Since(start) > 500*time.Millisecond {
		t.Fatal("a cancelled caller must not keep waiting")
	}
	if in.calls.Load() != 1 {
		t.Fatal("a cancelled caller must not reach the safe")
	}
}

func TestEventsAreReportedForMetrics(t *testing.T) {
	var mu sync.Mutex
	got := map[string]int{}
	in := &inner{script: []error{&provider.RateLimitError{RetryAfter: time.Hour}}}
	w := safelimit.Wrap(in, safelimit.Options{MaxCooldownWait: time.Millisecond, OnEvent: func(e string) { mu.Lock(); got[e]++; mu.Unlock() }})
	_, _ = w.Get(context.Background(), ref)
	_, _ = w.Get(context.Background(), ref)
	mu.Lock()
	defer mu.Unlock()
	if got["upstream_429"] != 1 || got["throttled"] != 2 {
		t.Fatalf("events: %v", got)
	}
}
