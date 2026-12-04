package beyondinsight

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// oauthSafe issues numbered tokens (t1, t2, ...) and counts them. An API call is refused with 401 when
// reject says so for the presented token.
func oauthSafe(t *testing.T, expiresIn int, reject func(token string) bool) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	var tokens atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/Auth/connect/token") {
			time.Sleep(20 * time.Millisecond) // a real Safe takes a moment: this is what makes a stampede visible
			n := tokens.Add(1)
			fmt.Fprintf(w, `{"access_token":"t%d","expires_in":%d}`, n, expiresIn)
			return
		}
		tok := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		if reject != nil && reject(tok) {
			w.WriteHeader(401)
			return
		}
		w.Write([]byte(`"ok"`))
	}))
	t.Cleanup(srv.Close)
	return srv, &tokens
}

func newOAuthClient(t *testing.T, srv *httptest.Server) *Client {
	t.Helper()
	c, err := NewClient("ps", map[string]any{"base_url": srv.URL + "/BeyondTrust/api/public/v3", "auth": "oauth", "client_id": "id", "client_secret": "s"})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func parallel(n int, fn func()) {
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); fn() }()
	}
	wg.Wait()
}

// Many requests that find no session at once must sign in once, not once each.
func TestConcurrentFirstRequestsSignInOnce(t *testing.T) {
	srv, tokens := oauthSafe(t, 3600, nil)
	c := newOAuthClient(t, srv)
	parallel(20, func() {
		if st, _, err := c.Do(context.Background(), "GET", "/x", nil); err != nil || st != 200 {
			t.Errorf("%d %v", st, err)
		}
	})
	if n := tokens.Load(); n != 1 {
		t.Fatalf("%d sign-ins for 20 concurrent first requests, want 1", n)
	}
}

// When the session is rejected, one renewal serves everyone: a request that fails after another has
// already renewed must use the new session instead of throwing it away.
func TestAnExpiredSessionIsRenewedOnceForAllRequests(t *testing.T) {
	srv, tokens := oauthSafe(t, 3600, func(tok string) bool { return tok == "t1" })
	c := newOAuthClient(t, srv)
	parallel(20, func() {
		if st, _, err := c.Do(context.Background(), "GET", "/x", nil); err != nil || st != 200 {
			t.Errorf("%d %v", st, err)
		}
	})
	if n := tokens.Load(); n != 2 {
		t.Fatalf("%d sign-ins, want 2 (the first, and one renewal for everybody)", n)
	}
}

// A token that lives under 30 seconds used to count as already expired, so every call signed in again.
func TestShortLivedTokensAreReused(t *testing.T) {
	srv, tokens := oauthSafe(t, 10, nil)
	c := newOAuthClient(t, srv)
	for i := 0; i < 5; i++ {
		if st, _, err := c.Do(context.Background(), "GET", "/x", nil); err != nil || st != 200 {
			t.Fatalf("%d %v", st, err)
		}
	}
	if n := tokens.Load(); n != 1 {
		t.Fatalf("%d sign-ins for 5 sequential calls with a 10 s token, want 1", n)
	}
}

// A Ping proves a fresh sign-in works, so it does sign in again.
func TestPingSignsInAgain(t *testing.T) {
	srv, tokens := oauthSafe(t, 3600, nil)
	c := newOAuthClient(t, srv)
	if _, _, err := c.Do(context.Background(), "GET", "/x", nil); err != nil {
		t.Fatal(err)
	}
	if err := c.Ping(context.Background()); err != nil {
		t.Fatal(err)
	}
	if n := tokens.Load(); n != 2 {
		t.Fatalf("%d sign-ins, want 2", n)
	}
}
