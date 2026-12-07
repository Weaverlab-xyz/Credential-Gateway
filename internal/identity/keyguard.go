package identity

import (
	"errors"
	"net/http"
	"sync"
	"time"
)

// keyFetchEvery is the shortest time between two fetches of an issuer's signing keys.
const keyFetchEvery = 10 * time.Second

var errKeyFetchThrottled = errors.New("signing keys were fetched moments ago; not fetching again yet")

// throttledTransport limits how often the issuer's key set is fetched. go-oidc fetches it again for every
// token whose key id it does not know, so anyone who can reach the gateway could make it call the issuer
// once per request with made-up tokens. Limiting the fetches, not the tokens, keeps this safe for real
// users: a key already fetched verifies tokens at any rate, and a fetch an attacker's token causes also
// loads the issuer's new keys for everyone else.
type throttledTransport struct {
	next http.RoundTripper
	now  func() time.Time

	mu   sync.Mutex
	last time.Time
}

func newThrottledTransport(next http.RoundTripper) *throttledTransport {
	if next == nil {
		next = http.DefaultTransport
	}
	return &throttledTransport{next: next, now: time.Now}
}

func (t *throttledTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	t.mu.Lock()
	if !t.last.IsZero() && t.now().Sub(t.last) < keyFetchEvery {
		t.mu.Unlock()
		return nil, errKeyFetchThrottled
	}
	t.last = t.now()
	t.mu.Unlock()
	return t.next.RoundTrip(req)
}

// throttledClient returns hc with its transport limited to one request per keyFetchEvery.
func throttledClient(hc *http.Client) *http.Client {
	c := *hc
	c.Transport = newThrottledTransport(hc.Transport)
	return &c
}
