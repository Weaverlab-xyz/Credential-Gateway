package identity

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func TestKeyFetchesAreLimitedNotTokens(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { hits.Add(1) }))
	defer srv.Close()
	tr := newThrottledTransport(http.DefaultTransport)
	now := time.Now()
	tr.now = func() time.Time { return now }
	get := func() error {
		req, _ := http.NewRequest(http.MethodGet, srv.URL, nil)
		resp, err := tr.RoundTrip(req)
		if err == nil {
			_ = resp.Body.Close()
		}
		return err
	}

	if err := get(); err != nil {
		t.Fatalf("the first fetch must go through: %v", err)
	}
	for i := 0; i < 50; i++ {
		if err := get(); !errors.Is(err, errKeyFetchThrottled) {
			t.Fatalf("fetches within the window must be refused: %v", err)
		}
	}
	if hits.Load() != 1 {
		t.Fatalf("the issuer was called %d times, want 1", hits.Load())
	}
	now = now.Add(keyFetchEvery + time.Second)
	if err := get(); err != nil || hits.Load() != 2 {
		t.Fatalf("a later fetch may go through: %v, %d calls", err, hits.Load())
	}
}

func TestThrottledClientKeepsTheClientSettings(t *testing.T) {
	hc := &http.Client{Timeout: 7 * time.Second}
	c := throttledClient(hc)
	if c.Timeout != 7*time.Second || c.Transport == hc.Transport {
		t.Fatalf("timeout kept and transport wrapped: %+v", c)
	}
}
