package oauth2cc

import (
	"context"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type fakeAS struct {
	srv     *httptest.Server
	calls   atomic.Int64
	status  int
	body    string
	last    atomic.Value // url.Values
	lastHdr atomic.Value // http.Header
}

func newAS(t *testing.T) *fakeAS {
	t.Helper()
	as := &fakeAS{status: 200, body: `{"access_token":"tok-1","token_type":"Bearer","expires_in":3600}`}
	as.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		as.calls.Add(1)
		_ = r.ParseForm()
		as.last.Store(r.PostForm)
		as.lastHdr.Store(r.Header.Clone())
		w.WriteHeader(as.status)
		fmt.Fprint(w, as.body)
	}))
	t.Cleanup(as.srv.Close)
	return as
}

func params(as *fakeAS) Params {
	return Params{Key: "c", TokenURL: as.srv.URL, ClientID: "my id", ClientSecret: "s3cret+/=", Scope: "read write"}
}

func TestOneExchangeServesManyRequestsUntilTheTokenExpires(t *testing.T) {
	as := newAS(t)
	now := time.Now()
	e := &Exchanger{Now: func() time.Time { return now }}
	for i := 0; i < 5; i++ {
		tok, err := e.Token(context.Background(), as.srv.Client(), params(as))
		if err != nil || tok != "tok-1" {
			t.Fatalf("token: %q %v", tok, err)
		}
	}
	if as.calls.Load() != 1 {
		t.Fatalf("five requests should share one exchange, made %d", as.calls.Load())
	}
	now = now.Add(3600*time.Second - 20*time.Second) // inside the 30s skew: treated as expired
	as.body = `{"access_token":"tok-2","token_type":"bearer","expires_in":3600}`
	if tok, _ := e.Token(context.Background(), as.srv.Client(), params(as)); tok != "tok-2" || as.calls.Load() != 2 {
		t.Fatalf("a token about to expire must be replaced: %q after %d calls", tok, as.calls.Load())
	}
}

func TestBasicAuthIsFormEncodedAndScopeIsSent(t *testing.T) {
	as := newAS(t)
	e := &Exchanger{}
	if _, err := e.Token(context.Background(), as.srv.Client(), params(as)); err != nil {
		t.Fatal(err)
	}
	form := as.last.Load().(url.Values)
	if form.Get("grant_type") != "client_credentials" || form.Get("scope") != "read write" || form.Get("client_secret") != "" {
		t.Fatalf("form: %v", form)
	}
	auth := as.lastHdr.Load().(http.Header).Get("Authorization")
	raw, _ := base64.StdEncoding.DecodeString(strings.TrimPrefix(auth, "Basic "))
	if string(raw) != "my+id:s3cret%2B%2F%3D" {
		t.Fatalf("RFC 6749 says encode before Basic-encoding: %q", raw)
	}
}

func TestBodyAuthStyleSendsCredentialsInTheForm(t *testing.T) {
	as := newAS(t)
	p := params(as)
	p.AuthStyle = "body"
	if _, err := (&Exchanger{}).Token(context.Background(), as.srv.Client(), p); err != nil {
		t.Fatal(err)
	}
	form := as.last.Load().(url.Values)
	if form.Get("client_id") != "my id" || form.Get("client_secret") != "s3cret+/=" {
		t.Fatalf("form: %v", form)
	}
	if as.lastHdr.Load().(http.Header).Get("Authorization") != "" {
		t.Fatal("body style must not also send Basic auth")
	}
}

func TestConcurrentRequestsMakeOneExchange(t *testing.T) {
	as := newAS(t)
	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		as.calls.Add(1)
		time.Sleep(150 * time.Millisecond)
		fmt.Fprint(w, as.body)
	}))
	defer slow.Close()
	p := params(as)
	p.TokenURL = slow.URL
	e := &Exchanger{}
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if tok, err := e.Token(context.Background(), slow.Client(), p); err != nil || tok != "tok-1" {
				t.Errorf("token %q %v", tok, err)
			}
		}()
	}
	wg.Wait()
	if as.calls.Load() != 1 {
		t.Fatalf("twenty simultaneous requests must cause one exchange, caused %d", as.calls.Load())
	}
}

func TestARotatedSecretDoesNotReuseTheOldToken(t *testing.T) {
	as := newAS(t)
	e := &Exchanger{}
	p := params(as)
	_, _ = e.Token(context.Background(), as.srv.Client(), p)
	p.ClientSecret = "rotated"
	as.body = `{"access_token":"tok-new","expires_in":3600}`
	if tok, _ := e.Token(context.Background(), as.srv.Client(), p); tok != "tok-new" {
		t.Fatalf("a rotated client secret must get a fresh token, got %q", tok)
	}
}

func TestFailuresNameTheStatusOrErrorCodeButNeverTheBody(t *testing.T) {
	as := newAS(t)
	as.status, as.body = 401, `{"error":"invalid_client","error_description":"bad secret s3cret+/="}`
	_, err := (&Exchanger{}).Token(context.Background(), as.srv.Client(), params(as))
	if err == nil || !strings.Contains(err.Error(), "HTTP 401") || !strings.Contains(err.Error(), "invalid_client") {
		t.Fatalf("error: %v", err)
	}
	if strings.Contains(err.Error(), "s3cret") || strings.Contains(err.Error(), "bad secret") {
		t.Fatalf("the response body must never reach an error: %v", err)
	}
	as.status, as.body = 200, `{"token_type":"Bearer"}`
	if _, err := (&Exchanger{}).Token(context.Background(), as.srv.Client(), params(as)); err == nil || !strings.Contains(err.Error(), "access_token") {
		t.Fatalf("missing token: %v", err)
	}
	as.body = `{"access_token":"x","token_type":"mac"}`
	if _, err := (&Exchanger{}).Token(context.Background(), as.srv.Client(), params(as)); err == nil || !strings.Contains(err.Error(), "only Bearer") {
		t.Fatalf("non-bearer token type: %v", err)
	}
}

func TestAFailedExchangeIsNotCachedAndExpiresInMayBeAString(t *testing.T) {
	as := newAS(t)
	e := &Exchanger{}
	as.status = 500
	if _, err := e.Token(context.Background(), as.srv.Client(), params(as)); err == nil {
		t.Fatal("expected failure")
	}
	as.status, as.body = 200, `{"access_token":"tok-s","expires_in":"7200"}`
	if tok, err := e.Token(context.Background(), as.srv.Client(), params(as)); err != nil || tok != "tok-s" {
		t.Fatalf("a failure must not be cached: %q %v", tok, err)
	}
}
