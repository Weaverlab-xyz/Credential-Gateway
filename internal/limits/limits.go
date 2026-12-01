// Package limits protects the APIs the gateway calls, and the gateway itself, from a caller that
// asks for too much: a request-rate ceiling for a destination (so one vendor's quota is not burned
// through), a fair-share rate per caller (so one runaway job cannot starve the others), and a cap
// on requests in flight. Limits fail fast: a request over the limit is refused at once with a
// Retry-After, it is never queued, so a spike cannot pile up memory or hold connections open.
//
// Rates are per gateway instance. Give the whole fleet's budget and the fleet size and each
// instance takes its share, as for a Safe's rate limit.
package limits

import (
	"math"
	"sync"
	"time"
)

// bucket is a token bucket that, unlike golang.org/x/time/rate, can take a token back. That matters
// when a request passes one check and is then refused by the next: it must not have spent the
// first bucket's budget.
type bucket struct {
	mu     sync.Mutex
	rate   float64 // tokens per second
	burst  float64
	tokens float64
	last   time.Time
}

func newBucketAt(ratePerSec float64, burst int, now time.Time) *bucket {
	return &bucket{rate: ratePerSec, burst: float64(burst), tokens: float64(burst), last: now}
}

func (b *bucket) refill(now time.Time) {
	if d := now.Sub(b.last); d > 0 {
		b.tokens = math.Min(b.burst, b.tokens+d.Seconds()*b.rate)
		b.last = now
	}
}

// take spends one token. When there is none it spends nothing and says how long until there is.
func (b *bucket) take(now time.Time) (ok bool, wait time.Duration) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.refill(now)
	if b.tokens >= 1 {
		b.tokens--
		return true, 0
	}
	return false, time.Duration((1 - b.tokens) / b.rate * float64(time.Second))
}

// give returns a token taken by take.
func (b *bucket) give() {
	b.mu.Lock()
	b.tokens = math.Min(b.burst, b.tokens+1)
	b.mu.Unlock()
}

// Config describes one Limiter. A zero field means "no limit of that kind".
type Config struct {
	RPS           float64 // all callers together, requests per second for the whole fleet
	Burst         int     // bucket size for RPS; default: this instance's share, at least 1
	CallerRPS     float64 // each caller separately, requests per second for the whole fleet
	CallerBurst   int
	MaxConcurrent int // requests in flight at once on this instance
}

// Enabled reports whether the config limits anything.
func (c Config) Enabled() bool { return c.RPS > 0 || c.CallerRPS > 0 || c.MaxConcurrent > 0 }

// Reasons a request is refused; they are metric label values.
const (
	ReasonRate        = "rate"
	ReasonCallerRate  = "caller_rate"
	ReasonConcurrency = "concurrency"
)

// Decision is the outcome of Acquire.
type Decision struct {
	OK         bool
	Reason     string        // when !OK
	RetryAfter time.Duration // when !OK: how long until a retry can succeed (at least 1s for concurrency)
}

// Limiter enforces one Config.
type Limiter struct {
	cfg   Config
	fleet int
	all   *bucket
	sem   chan struct{}

	mu      sync.Mutex
	callers map[string]*bucket
}

// New builds a Limiter. fleetSize is how many gateway instances share the rate budgets (<=1: one).
func New(cfg Config, fleetSize int) *Limiter {
	if fleetSize < 1 {
		fleetSize = 1
	}
	l := &Limiter{cfg: cfg, fleet: fleetSize, callers: map[string]*bucket{}}
	if cfg.RPS > 0 {
		l.all = newBucket(cfg.RPS, cfg.Burst, fleetSize)
	}
	if cfg.MaxConcurrent > 0 {
		l.sem = make(chan struct{}, cfg.MaxConcurrent)
	}
	return l
}

func newBucket(rps float64, burst, fleet int) *bucket {
	share := rps / float64(fleet)
	b := burst
	if b <= 0 {
		b = int(math.Ceil(share))
	}
	if b < 1 {
		b = 1
	}
	return newBucketAt(share, b, time.Now())
}

func (l *Limiter) callerBucket(caller string) *bucket {
	l.mu.Lock()
	defer l.mu.Unlock()
	b := l.callers[caller]
	if b == nil {
		b = newBucket(l.cfg.CallerRPS, l.cfg.CallerBurst, l.fleet)
		l.callers[caller] = b // bounded: one per configured caller name
	}
	return b
}

func ceilSecond(d time.Duration) time.Duration {
	if d < time.Second {
		return time.Second
	}
	return (d + time.Second - 1) / time.Second * time.Second
}

// Acquire admits or refuses a request from caller. On success the returned release must be called
// when the request finishes (it frees a concurrency slot); it is always safe to call.
func (l *Limiter) Acquire(caller string) (release func(), d Decision) {
	noop := func() {}
	var taken []*bucket
	refund := func() {
		for _, b := range taken {
			b.give()
		}
	}
	take := func(b *bucket, reason string) *Decision {
		ok, wait := b.take(time.Now())
		if !ok {
			refund()
			return &Decision{Reason: reason, RetryAfter: ceilSecond(wait)}
		}
		taken = append(taken, b)
		return nil
	}
	if l.all != nil {
		if dec := take(l.all, ReasonRate); dec != nil {
			return noop, *dec
		}
	}
	if l.cfg.CallerRPS > 0 {
		if dec := take(l.callerBucket(caller), ReasonCallerRate); dec != nil {
			return noop, *dec
		}
	}
	if l.sem != nil {
		select {
		case l.sem <- struct{}{}:
			var once sync.Once
			return func() { once.Do(func() { <-l.sem }) }, Decision{OK: true}
		default:
			refund()
			return noop, Decision{Reason: ReasonConcurrency, RetryAfter: time.Second}
		}
	}
	return noop, Decision{OK: true}
}
