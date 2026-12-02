package limits

import (
	"testing"
	"time"
)

func TestConnectorRateCeilingFailsFastWithRetryAfter(t *testing.T) {
	l := New(Config{RPS: 2, Burst: 2}, 1)
	for i := 0; i < 2; i++ {
		if _, d := l.Acquire("a", ""); !d.OK {
			t.Fatalf("burst request %d refused: %+v", i, d)
		}
	}
	start := time.Now()
	_, d := l.Acquire("a", "")
	if d.OK || d.Reason != ReasonRate || d.RetryAfter < time.Second {
		t.Fatalf("over the ceiling must be refused with a Retry-After of at least 1s: %+v", d)
	}
	if time.Since(start) > 100*time.Millisecond {
		t.Fatal("a limited request must be refused at once, never queued")
	}
}

func TestOneCallerCannotStarveAnother(t *testing.T) {
	l := New(Config{CallerRPS: 1, CallerBurst: 1}, 1)
	if _, d := l.Acquire("noisy", ""); !d.OK {
		t.Fatal("first request admitted")
	}
	if _, d := l.Acquire("noisy", ""); d.OK || d.Reason != ReasonCallerRate {
		t.Fatalf("the noisy caller is over its share: %+v", d)
	}
	if _, d := l.Acquire("quiet", ""); !d.OK {
		t.Fatal("another caller has its own bucket and must be unaffected")
	}
}

func TestFleetSizeSplitsTheBudget(t *testing.T) {
	// 10 rps across 5 instances is 2 rps here; with no explicit burst the bucket holds 2
	l := New(Config{RPS: 10}, 5)
	n := 0
	for {
		if _, d := l.Acquire("a", ""); !d.OK {
			break
		}
		n++
		if n > 50 {
			t.Fatal("never limited")
		}
	}
	if n != 2 {
		t.Fatalf("this instance should admit its share (2), admitted %d", n)
	}
}

func TestConcurrencyCapFreesSlotsOnRelease(t *testing.T) {
	l := New(Config{MaxConcurrent: 2}, 1)
	r1, d1 := l.Acquire("a", "")
	r2, d2 := l.Acquire("a", "")
	if !d1.OK || !d2.OK {
		t.Fatal("two in flight are allowed")
	}
	if _, d := l.Acquire("a", ""); d.OK || d.Reason != ReasonConcurrency || d.RetryAfter < time.Second {
		t.Fatalf("a third must be refused: %+v", d)
	}
	r1()
	r1() // releasing twice must not free two slots
	if _, d := l.Acquire("a", ""); !d.OK {
		t.Fatal("a released slot is reusable")
	}
	if _, d := l.Acquire("a", ""); d.OK {
		t.Fatal("double release freed more than one slot")
	}
	r2()
}

func TestRefusedByLaterCheckDoesNotSpendEarlierTokens(t *testing.T) {
	// two tokens, one slot, a slow refill: the second request is refused on concurrency, and the
	// token it reserved must be handed back, or the third request (after the slot is freed) would
	// find the bucket empty
	l := New(Config{RPS: 0.01, Burst: 2, MaxConcurrent: 1}, 1)
	rel, d := l.Acquire("a", "")
	if !d.OK {
		t.Fatal("first request admitted")
	}
	if _, d := l.Acquire("a", ""); d.OK || d.Reason != ReasonConcurrency {
		t.Fatalf("second request must be refused on concurrency: %+v", d)
	}
	rel()
	if _, d := l.Acquire("a", ""); !d.OK {
		t.Fatalf("the refused request must not have spent a token: %+v", d)
	}
}

func TestNoLimitsAdmitsEverything(t *testing.T) {
	l := New(Config{}, 1)
	for i := 0; i < 1000; i++ {
		if _, d := l.Acquire("a", ""); !d.OK {
			t.Fatal("no limits configured")
		}
	}
	if (Config{}).Enabled() {
		t.Fatal("an empty config limits nothing")
	}
}

func TestOneAgentRunCannotUseUpTheBudgetOfTheOthers(t *testing.T) {
	l := New(Config{ActorRPS: 1, ActorBurst: 1}, 1)
	if _, d := l.Acquire("agents", "run-1"); !d.OK {
		t.Fatal("first request of run-1")
	}
	if _, d := l.Acquire("agents", "run-1"); d.OK || d.Reason != ReasonActorRate {
		t.Fatalf("run-1 is over its own share: %+v", d)
	}
	if _, d := l.Acquire("agents", "run-2"); !d.OK {
		t.Fatal("run-2 has its own bucket, even behind the same caller")
	}
	// without a verified actor only caller-level limits apply: the actor limit cannot be dodged by
	// naming yourself, and a caller with no identity is simply not subject to it
	if _, d := l.Acquire("agents", ""); !d.OK {
		t.Fatal("no actor, no actor limit")
	}
}

func TestActorTableIsBoundedAndForgetsIdleActors(t *testing.T) {
	l := New(Config{ActorRPS: 1000}, 1)
	for i := 0; i < maxActors+500; i++ {
		l.Acquire("c", "actor-"+string(rune(0x4e00+i%20000))+string(rune(0x4e00+i/20000)))
	}
	l.mu.Lock()
	n := len(l.actors)
	l.mu.Unlock()
	if n > maxActors {
		t.Fatalf("the actor table must stay bounded, has %d", n)
	}
}

func TestActorLimitRefundsWhenALaterCheckRefuses(t *testing.T) {
	l := New(Config{ActorRPS: 0.01, ActorBurst: 2, MaxConcurrent: 1}, 1)
	rel, d := l.Acquire("c", "a")
	if !d.OK {
		t.Fatal("first")
	}
	if _, d := l.Acquire("c", "a"); d.OK || d.Reason != ReasonConcurrency {
		t.Fatalf("second must be refused on concurrency: %+v", d)
	}
	rel()
	if _, d := l.Acquire("c", "a"); !d.OK {
		t.Fatalf("the refused request must not have spent the actor's token: %+v", d)
	}
}
