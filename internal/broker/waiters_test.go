package broker_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/Weaverlab-xyz/Credential-Gateway/internal/broker"
	"github.com/Weaverlab-xyz/Credential-Gateway/internal/provider"
)

// A Safe that is slow to answer holds the secret's entry for the whole fetch. Callers queued behind it
// must leave when their own deadline ends, not wait out the fetch.
func TestWaitersLeaveWhenTheirContextEnds(t *testing.T) {
	f := newFake()
	f.set(func(f *fake) { f.delay = 700 * time.Millisecond })
	b := broker.New()
	defer b.Close()
	b.Add(f, broker.Policy{})

	started := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		close(started)
		_, err := b.Get(context.Background(), "f", provider.Ref{"k": "v"})
		done <- err
	}()
	<-started
	time.Sleep(50 * time.Millisecond) // let the first fetch take the entry

	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	t0 := time.Now()
	_, err := b.Get(ctx, "f", provider.Ref{"k": "v"})
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("a queued caller past its deadline should get its context error, got %v", err)
	}
	if d := time.Since(t0); d > 400*time.Millisecond {
		t.Fatalf("the waiter stayed %v: it waited out the fetch", d)
	}
	if err := <-done; err != nil {
		t.Fatalf("the fetch itself must still succeed: %v", err)
	}
}

// Without a deadline, concurrent callers still share one fetch (the point of holding the entry).
func TestConcurrentCallersStillShareOneFetch(t *testing.T) {
	f := newFake()
	f.set(func(f *fake) { f.delay = 150 * time.Millisecond })
	b := broker.New()
	defer b.Close()
	b.Add(f, broker.Policy{TTL: time.Minute})
	errs := make(chan error, 5)
	for i := 0; i < 5; i++ {
		go func() { _, err := b.Get(context.Background(), "f", provider.Ref{"k": "v"}); errs <- err }()
	}
	for i := 0; i < 5; i++ {
		if err := <-errs; err != nil {
			t.Fatal(err)
		}
	}
	if n := f.gens.Load(); n != 1 {
		t.Fatalf("%d fetches for 5 concurrent callers, want 1", n)
	}
}
