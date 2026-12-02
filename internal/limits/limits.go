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
	"sort"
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
	ActorRPS      float64 // each verified actor (an agent run, a pod) separately, per second for the whole fleet
	ActorBurst    int
	MaxConcurrent int // requests in flight at once on this instance
}

// Enabled reports whether the config limits anything.
func (c Config) Enabled() bool {
	return c.RPS > 0 || c.CallerRPS > 0 || c.ActorRPS > 0 || c.MaxConcurrent > 0
}

// Reasons a request is refused; they are metric label values.
const (
	ReasonRate        = "rate"
	ReasonCallerRate  = "caller_rate"
	ReasonActorRate   = "actor_rate"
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
	actors  map[string]*actorBucket
}

// actorBucket is a bucket for one verified actor, remembered while it is active. Actors come and
// go (every agent run may be a new one), so the table is bounded and idle entries are dropped.
type actorBucket struct {
	b    *bucket
	used time.Time
}

const (
	maxActors     = 20000
	actorIdleTime = 10 * time.Minute
)

// New builds a Limiter. fleetSize is how many gateway instances share the rate budgets (<=1: one).
func New(cfg Config, fleetSize int) *Limiter {
	if fleetSize < 1 {
		fleetSize = 1
	}
	l := &Limiter{cfg: cfg, fleet: fleetSize, callers: map[string]*bucket{}, actors: map[string]*actorBucket{}}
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

// actorBucket finds or makes the bucket of one verified actor. A full table first drops actors
// idle for ten minutes; if it is still full the least recently used tenth goes.
func (l *Limiter) actorBucket(actor string) *bucket {
	now := time.Now()
	l.mu.Lock()
	defer l.mu.Unlock()
	if ab := l.actors[actor]; ab != nil {
		ab.used = now
		return ab.b
	}
	if len(l.actors) >= maxActors {
		for k, ab := range l.actors {
			if now.Sub(ab.used) > actorIdleTime {
				delete(l.actors, k)
			}
		}
		if len(l.actors) >= maxActors {
			type kv struct {
				k string
				t time.Time
			}
			all := make([]kv, 0, len(l.actors))
			for k, ab := range l.actors {
				all = append(all, kv{k, ab.used})
			}
			sort.Slice(all, func(i, j int) bool { return all[i].t.Before(all[j].t) })
			for _, e := range all[:len(all)/10+1] {
				delete(l.actors, e.k)
			}
		}
	}
	ab := &actorBucket{b: newBucket(l.cfg.ActorRPS, l.cfg.ActorBurst, l.fleet), used: now}
	l.actors[actor] = ab
	return ab.b
}

func ceilSecond(d time.Duration) time.Duration {
	if d < time.Second {
		return time.Second
	}
	return (d + time.Second - 1) / time.Second * time.Second
}

// Acquire admits or refuses a request from caller. actor is the verified identity behind it (a
// token's subject), or empty when there is none, in which case only the caller-level limits apply.
// On success the returned release must be called when the request finishes (it frees a concurrency
// slot); it is always safe to call.
func (l *Limiter) Acquire(caller, actor string) (release func(), d Decision) {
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
	if l.cfg.ActorRPS > 0 && actor != "" {
		if dec := take(l.actorBucket(actor), ReasonActorRate); dec != nil {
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
