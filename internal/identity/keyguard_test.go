package identity

import (
	"context"
	"encoding/base64"
	"errors"
	"testing"
	"time"
)

type countingKeys struct {
	calls int
	okKid string
}

func (c *countingKeys) VerifySignature(_ context.Context, raw string) ([]byte, error) {
	c.calls++
	if tokenKid(raw) == c.okKid {
		return []byte("{}"), nil
	}
	return nil, errors.New("unknown key")
}

func tok(kid string) string {
	return base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256","kid":"`+kid+`"}`)) + ".e30.sig"
}

func TestUnknownKeyIdsDoNotCauseAFetchPerRequest(t *testing.T) {
	in := &countingKeys{okKid: "good"}
	g := newGuardedKeySet(in)
	now := time.Now()
	g.now = func() time.Time { return now }

	for i := 0; i < 50; i++ {
		_, _ = g.VerifySignature(context.Background(), tok("made-up"))
	}
	if in.calls != 1 {
		t.Fatalf("50 unknown key ids reached the issuer %d times, want 1", in.calls)
	}
	now = now.Add(unknownKidWait + time.Second)
	_, _ = g.VerifySignature(context.Background(), tok("another"))
	if in.calls != 2 {
		t.Fatalf("a later attempt may refresh again: %d", in.calls)
	}
}

func TestAKnownKeyIsNeverThrottled(t *testing.T) {
	in := &countingKeys{okKid: "good"}
	g := newGuardedKeySet(in)
	if _, err := g.VerifySignature(context.Background(), tok("good")); err != nil {
		t.Fatal(err)
	}
	_, _ = g.VerifySignature(context.Background(), tok("bad")) // starts the wait
	for i := 0; i < 5; i++ {
		if _, err := g.VerifySignature(context.Background(), tok("good")); err != nil {
			t.Fatalf("a valid token must still verify while unknown ids are throttled: %v", err)
		}
	}
}
