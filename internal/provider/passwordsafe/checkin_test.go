package passwordsafe

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Weaverlab-xyz/Credential-Gateway/internal/provider"
)

// fakeSafe serves just enough of Password Safe for one checkout. checkin decides the check-in's answer.
func fakeSafe(t *testing.T, checkin func(n int, w http.ResponseWriter)) (*httptest.Server, *atomic.Int32, *atomic.Int32) {
	t.Helper()
	var checkins, requests atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := r.URL.Path
		switch {
		case strings.HasSuffix(p, "/Auth/SignAppin"):
			w.WriteHeader(200)
		case strings.HasSuffix(p, "/ManagedAccounts"):
			_, _ = w.Write([]byte(`{"SystemId":1,"AccountId":2,"AccountName":"svc","SystemName":"db01"}`))
		case strings.HasSuffix(p, "/Requests") && r.Method == "POST":
			requests.Add(1)
			_, _ = w.Write([]byte(`"77"`))
		case strings.Contains(p, "/Credentials/"):
			_, _ = w.Write([]byte(`"s3cret"`))
		case strings.HasSuffix(p, "/Checkin"):
			checkin(int(checkins.Add(1)), w)
		default:
			w.WriteHeader(404)
		}
	}))
	t.Cleanup(srv.Close)
	return srv, &checkins, &requests
}

func newProvider(t *testing.T, srv *httptest.Server) provider.Provider {
	t.Helper()
	p, err := New("ps", map[string]any{"base_url": srv.URL + "/BeyondTrust/api/public/v3", "api_key": "k", "runas": "u"})
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func fast(t *testing.T) {
	t.Helper()
	old := checkinWaits
	checkinWaits = []time.Duration{time.Millisecond, time.Millisecond, time.Millisecond, time.Millisecond}
	t.Cleanup(func() { checkinWaits = old })
}

// A busy Safe (429) at check-in must not leave the request open: it is retried.
func TestCheckinRetriesWhenTheSafeIsBusy(t *testing.T) {
	fast(t)
	srv, checkins, _ := fakeSafe(t, func(n int, w http.ResponseWriter) {
		if n < 3 {
			w.Header().Set("Retry-After", "0")
			w.WriteHeader(429)
			return
		}
		w.WriteHeader(204)
	})
	sec, err := newProvider(t, srv).Get(context.Background(), provider.Ref{"system": "db01", "account": "svc"})
	if err != nil {
		t.Fatal(err)
	}
	if err := sec.Release(context.Background()); err != nil {
		t.Fatalf("release should succeed after retries: %v", err)
	}
	if checkins.Load() != 3 {
		t.Fatalf("%d check-in attempts, want 3", checkins.Load())
	}
	if err := sec.Release(context.Background()); err != nil || checkins.Load() != 3 {
		t.Fatal("a second Release after success must be a no-op")
	}
}

// If check-in never succeeds, Release says so (it must not report a release that did not happen),
// and a later call tries again.
func TestCheckinFailureIsReportedNotSwallowed(t *testing.T) {
	fast(t)
	srv, checkins, _ := fakeSafe(t, func(n int, w http.ResponseWriter) { w.WriteHeader(500) })
	sec, err := newProvider(t, srv).Get(context.Background(), provider.Ref{"system": "db01", "account": "svc"})
	if err != nil {
		t.Fatal(err)
	}
	if err := sec.Release(context.Background()); err == nil {
		t.Fatal("a check-in that failed every attempt must be an error")
	}
	first := checkins.Load()
	if first != int32(len(checkinWaits)+1) {
		t.Fatalf("%d attempts, want %d", first, len(checkinWaits)+1)
	}
	if err := sec.Release(context.Background()); err == nil || checkins.Load() <= first {
		t.Fatal("Release after a failed check-in must try again, and fail again here")
	}
}

// A request the Safe no longer knows (404) is already closed: that counts as released.
func TestCheckinOfAnAlreadyGoneRequestIsFine(t *testing.T) {
	fast(t)
	srv, _, _ := fakeSafe(t, func(n int, w http.ResponseWriter) { w.WriteHeader(404) })
	sec, err := newProvider(t, srv).Get(context.Background(), provider.Ref{"system": "db01", "account": "svc"})
	if err != nil {
		t.Fatal(err)
	}
	if err := sec.Release(context.Background()); err != nil {
		t.Fatal(err)
	}
}

// Check-in must outlive a cancelled caller context: that is exactly when it matters.
func TestCheckinRunsEvenIfTheCallerIsCancelled(t *testing.T) {
	fast(t)
	srv, checkins, _ := fakeSafe(t, func(n int, w http.ResponseWriter) { w.WriteHeader(204) })
	sec, err := newProvider(t, srv).Get(context.Background(), provider.Ref{"system": "db01", "account": "svc"})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := sec.Release(ctx); err != nil || checkins.Load() != 1 {
		t.Fatalf("err=%v attempts=%d", err, checkins.Load())
	}
}
