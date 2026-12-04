package identity

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
)

// unknownKidWait is how long after one failed lookup the gateway refuses to fetch the issuer's keys again
// for a key id it has never seen verify a token.
const unknownKidWait = 10 * time.Second

// guardedKeySet wraps a remote key set. go-oidc fetches the issuer's keys again for every token whose key id
// it does not know, so anyone who can reach the gateway could make it call the issuer once per request with
// made-up tokens. Key ids that have verified a token before are always passed through; an unknown one may
// trigger a fetch at most once per unknownKidWait.
type guardedKeySet struct {
	inner oidc.KeySet
	now   func() time.Time

	mu      sync.Mutex
	known   map[string]bool
	lastTry time.Time
}

func newGuardedKeySet(inner oidc.KeySet) *guardedKeySet {
	return &guardedKeySet{inner: inner, now: time.Now, known: map[string]bool{}}
}

var errKeyLookupThrottled = errors.New("unknown signing key id; key refresh throttled")

func (g *guardedKeySet) VerifySignature(ctx context.Context, raw string) ([]byte, error) {
	kid := tokenKid(raw)
	g.mu.Lock()
	known := g.known[kid]
	if !known {
		if !g.lastTry.IsZero() && g.now().Sub(g.lastTry) < unknownKidWait {
			g.mu.Unlock()
			return nil, errKeyLookupThrottled
		}
		g.lastTry = g.now()
	}
	g.mu.Unlock()

	payload, err := g.inner.VerifySignature(ctx, raw)
	if err == nil {
		g.mu.Lock()
		if len(g.known) < 64 { // bounded: an issuer has a handful of keys
			g.known[kid] = true
		}
		g.mu.Unlock()
	}
	return payload, err
}

// tokenKid reads the key id from a token's header without trusting it for anything else.
func tokenKid(raw string) string {
	h, _, ok := strings.Cut(raw, ".")
	if !ok {
		return ""
	}
	b, err := base64.RawURLEncoding.DecodeString(h)
	if err != nil {
		return ""
	}
	var hdr struct {
		Kid string `json:"kid"`
	}
	_ = json.Unmarshal(b, &hdr)
	if len(hdr.Kid) > 256 {
		return ""
	}
	return hdr.Kid
}
