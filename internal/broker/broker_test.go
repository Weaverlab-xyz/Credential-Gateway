package broker_test

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Weaverlab-xyz/Credential-Gateway/internal/broker"
	"github.com/Weaverlab-xyz/Credential-Gateway/internal/provider"
)

type fake struct {
	gen, revoked int32
	cacheFor     time.Duration // 0 = no CacheUntil
}

func (f *fake) Name() string { return "f" }
func (f *fake) Type() string { return "fake" }
func (f *fake) Get(ctx context.Context, ref provider.Ref) (*provider.Secret, error) {
	n := atomic.AddInt32(&f.gen, 1)
	s := &provider.Secret{Fields: map[string]string{"password": "p", "n": string(rune('0' + n))}, Release: provider.NopRelease,
		Revoke: func(context.Context) error { atomic.AddInt32(&f.revoked, 1); return nil }}
	if f.cacheFor > 0 {
		s.CacheUntil = time.Now().Add(f.cacheFor)
	}
	return s, nil
}

func TestDynamicLeaseCachedThenRevokedOnClose(t *testing.T) {
	f := &fake{cacheFor: time.Minute}
	b := broker.New()
	b.Add(f, 0) // provider ttl 0, but the secret carries its own expiry
	for i := 0; i < 5; i++ {
		if _, err := b.Get(context.Background(), "f", provider.Ref{"x": "y"}); err != nil {
			t.Fatal(err)
		}
	}
	if f.gen != 1 {
		t.Fatalf("expected one lease for five calls, got %d", f.gen)
	}
	if f.revoked != 0 {
		t.Fatal("lease revoked while still in use")
	}
	b.Close()
	if f.revoked != 1 {
		t.Fatalf("lease not revoked on close: %d", f.revoked)
	}
}

func TestExpiredLeaseIsRegeneratedAndOldRevoked(t *testing.T) {
	f := &fake{cacheFor: 60 * time.Millisecond}
	b := broker.New()
	b.Add(f, 0)
	b.Get(context.Background(), "f", provider.Ref{"x": "y"})
	time.Sleep(120 * time.Millisecond)
	b.Get(context.Background(), "f", provider.Ref{"x": "y"})
	if f.gen != 2 || f.revoked != 1 {
		t.Fatalf("gen=%d revoked=%d", f.gen, f.revoked)
	}
}

func TestUncacheableSecretNotRevokedEarly(t *testing.T) {
	f := &fake{} // no expiry, provider ttl 0: every call fetches; must not revoke what it just handed out
	b := broker.New()
	b.Add(f, 0)
	b.Get(context.Background(), "f", provider.Ref{"x": "y"})
	b.Get(context.Background(), "f", provider.Ref{"x": "y"})
	if f.gen != 2 || f.revoked != 0 {
		t.Fatalf("gen=%d revoked=%d", f.gen, f.revoked)
	}
}

func TestProviderTTLStillWorks(t *testing.T) {
	f := &fake{}
	b := broker.New()
	b.Add(f, time.Minute)
	b.Get(context.Background(), "f", provider.Ref{"x": "y"})
	b.Get(context.Background(), "f", provider.Ref{"x": "y"})
	if f.gen != 1 {
		t.Fatalf("static cache broken: gen=%d", f.gen)
	}
}
