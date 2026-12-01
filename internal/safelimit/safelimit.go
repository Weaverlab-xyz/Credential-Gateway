// Package safelimit protects a Safe from the gateway, and the gateway's callers from a
// Safe that is pushing back. It wraps a provider with two mechanisms:
//
//   - a token-bucket budget (requests per second, in the Safe's own units: API calls),
//     so a fleet of gateways stays under BeyondTrust's rate limit; and
//   - a cooldown: when the Safe answers 429 the whole Safe is paused for the time it
//     asked for (plus jitter, so replicas do not all return at the same instant).
//
// Neither mechanism ever queues a request for long. A request that would have to wait
// longer than MaxQueue (or through a cooldown longer than MaxCooldownWait) fails fast
// with a *provider.RateLimitError carrying the time to wait, which the proxy and CCP
// endpoint turn into 503 + Retry-After so the client can back off.
package safelimit

import (
	"context"
	"errors"
	"math/rand/v2"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/time/rate"

	"github.com/Weaverlab-xyz/Credential-Gateway/internal/provider"
)

// Options configures one Safe's protection.
type Options struct {
	// RPS is THIS process's share of the budget in API calls per second; 0 disables the
	// budget (the cooldown still applies). Burst is the bucket size; it is raised to at
	// least the heaviest operation so every operation can run.
	RPS   float64
	Burst int
	// GetWeight and RevalidateWeight are how many API calls one operation makes against
	// the Safe (a Password Safe read is about four: lookup, request, credential, check-in).
	GetWeight        int
	RevalidateWeight int
	// MaxQueue is the longest an operation waits for budget before failing fast (default 2s).
	MaxQueue time.Duration
	// MaxCooldownWait is the longest an operation waits out a Safe-imposed cooldown, inside
	// one request, before failing fast (default 5s).
	MaxCooldownWait time.Duration
	// DefaultRetryAfter is assumed when a Safe says 429 without saying how long (default 5s).
	DefaultRetryAfter time.Duration
	// Jitter adds up to this fraction of a cooldown (default 0.2).
	Jitter float64
	// Rand returns [0,1); tests replace it.
	Rand func() float64
	// OnEvent is told "waited", "throttled" or "upstream_429" (for metrics).
	OnEvent func(event string)
}

func (o *Options) defaults() {
	if o.GetWeight < 1 {
		o.GetWeight = 1
	}
	if o.RevalidateWeight < 1 {
		o.RevalidateWeight = 1
	}
	if o.MaxQueue <= 0 {
		o.MaxQueue = 2 * time.Second
	}
	if o.MaxCooldownWait <= 0 {
		o.MaxCooldownWait = 5 * time.Second
	}
	if o.DefaultRetryAfter <= 0 {
		o.DefaultRetryAfter = 5 * time.Second
	}
	if o.Jitter < 0 {
		o.Jitter = 0
	} else if o.Jitter == 0 {
		o.Jitter = 0.2
	}
	if o.Rand == nil {
		o.Rand = rand.Float64
	}
	if o.OnEvent == nil {
		o.OnEvent = func(string) {}
	}
	heaviest := max(o.GetWeight, o.RevalidateWeight)
	if o.Burst < heaviest {
		o.Burst = heaviest
	}
}

// Stats counts what the wrapper did.
type Stats struct {
	Waited      int64         // operations delayed by the budget
	Throttled   int64         // operations refused fast (budget or cooldown)
	Upstream429 int64         // 429 answers from the Safe
	Cooldown    time.Duration // time left on the current cooldown, if any
}

// Provider is the wrapped Safe. It implements provider.Provider, provider.Pinger and
// provider.Revalidator, delegating the latter two when the inner Safe supports them.
type Provider struct {
	inner provider.Provider
	lim   *rate.Limiter
	o     Options

	mu       sync.Mutex
	cooldown time.Time

	waited, throttled, u429 atomic.Int64
}

// Wrap protects p. With RPS 0 only the 429 cooldown is active.
func Wrap(p provider.Provider, o Options) *Provider {
	o.defaults()
	w := &Provider{inner: p, o: o}
	if o.RPS > 0 {
		w.lim = rate.NewLimiter(rate.Limit(o.RPS), o.Burst)
	}
	return w
}

func (w *Provider) Name() string { return w.inner.Name() }
func (w *Provider) Type() string { return w.inner.Type() }

// Unwrap returns the protected provider.
func (w *Provider) Unwrap() provider.Provider { return w.inner }

// Stats reports the wrapper's counters.
func (w *Provider) Stats() Stats {
	w.mu.Lock()
	cd := time.Until(w.cooldown)
	w.mu.Unlock()
	if cd < 0 {
		cd = 0
	}
	return Stats{Waited: w.waited.Load(), Throttled: w.throttled.Load(), Upstream429: w.u429.Load(), Cooldown: cd}
}

// Ping is not budgeted: it is an operator action from the console.
func (w *Provider) Ping(ctx context.Context) error {
	if p, ok := w.inner.(provider.Pinger); ok {
		return p.Ping(ctx)
	}
	return errors.New("this safe cannot be tested")
}

func (w *Provider) Get(ctx context.Context, ref provider.Ref) (*provider.Secret, error) {
	var out *provider.Secret
	err := w.run(ctx, w.o.GetWeight, func() error {
		var err error
		out, err = w.inner.Get(ctx, ref)
		return err
	})
	return out, err
}

func (w *Provider) Revalidate(ctx context.Context, ref provider.Ref, marker string) (bool, error) {
	rv, ok := w.inner.(provider.Revalidator)
	if !ok {
		return false, nil
	}
	var unchanged bool
	err := w.run(ctx, w.o.RevalidateWeight, func() error {
		var err error
		unchanged, err = rv.Revalidate(ctx, ref, marker)
		return err
	})
	return unchanged, err
}

// run admits an operation, runs it, and on a 429 pauses the Safe and retries once if the
// pause is short enough to wait out inside this request.
func (w *Provider) run(ctx context.Context, weight int, op func() error) error {
	for attempt := 0; ; attempt++ {
		if err := w.admit(ctx, weight); err != nil {
			return err
		}
		err := op()
		var rl *provider.RateLimitError
		if !errors.As(err, &rl) {
			return err
		}
		w.u429.Add(1)
		w.o.OnEvent("upstream_429")
		wait := w.startCooldown(rl.RetryAfter)
		if attempt == 0 && wait <= w.o.MaxCooldownWait {
			continue // admit() will wait out the cooldown, then we try once more
		}
		w.throttled.Add(1)
		w.o.OnEvent("throttled")
		return &provider.RateLimitError{RetryAfter: wait}
	}
}

// startCooldown pauses the Safe for the requested time plus jitter and returns it.
func (w *Provider) startCooldown(retryAfter time.Duration) time.Duration {
	if retryAfter <= 0 {
		retryAfter = w.o.DefaultRetryAfter
	}
	d := retryAfter + time.Duration(float64(retryAfter)*w.o.Jitter*w.o.Rand())
	until := time.Now().Add(d)
	w.mu.Lock()
	if until.After(w.cooldown) {
		w.cooldown = until
	}
	w.mu.Unlock()
	return d
}

// admit waits out a cooldown and takes budget, or fails fast with the time to wait.
func (w *Provider) admit(ctx context.Context, weight int) error {
	w.mu.Lock()
	remaining := time.Until(w.cooldown)
	w.mu.Unlock()
	if remaining > 0 {
		if remaining > w.o.MaxCooldownWait {
			w.throttled.Add(1)
			w.o.OnEvent("throttled")
			return &provider.RateLimitError{RetryAfter: remaining}
		}
		if err := sleep(ctx, remaining); err != nil {
			return err
		}
	}
	if w.lim == nil {
		return nil
	}
	r := w.lim.ReserveN(time.Now(), weight)
	if !r.OK() {
		w.throttled.Add(1)
		w.o.OnEvent("throttled")
		return &provider.RateLimitError{RetryAfter: w.o.MaxQueue}
	}
	delay := r.Delay()
	if delay > w.o.MaxQueue {
		r.Cancel() // give the budget back: we are not going to use it
		w.throttled.Add(1)
		w.o.OnEvent("throttled")
		return &provider.RateLimitError{RetryAfter: delay}
	}
	if delay > 0 {
		w.waited.Add(1)
		w.o.OnEvent("waited")
		if err := sleep(ctx, delay); err != nil {
			r.Cancel()
			return err
		}
	}
	return nil
}

func sleep(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
