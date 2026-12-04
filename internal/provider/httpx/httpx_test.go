package httpx

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func TestRedirectsStayOnTheSafesOwnHost(t *testing.T) {
	var elsewhere atomic.Int32
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		elsewhere.Add(1)
	}))
	defer other.Close()
	var sawBody atomic.Value
	safe := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/away":
			http.Redirect(w, r, other.URL+"/steal", http.StatusTemporaryRedirect) // 307 would re-send the body
		case "/same":
			http.Redirect(w, r, "/final", http.StatusTemporaryRedirect)
		case "/final":
			b := make([]byte, 64)
			n, _ := r.Body.Read(b)
			sawBody.Store(string(b[:n]))
			w.WriteHeader(204)
		}
	}))
	defer safe.Close()
	c, err := NewClient("", false)
	if err != nil {
		t.Fatal(err)
	}

	resp, err := c.Post(safe.URL+"/away", "application/x-www-form-urlencoded", strings.NewReader("client_secret=hunter2"))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 307 || elsewhere.Load() != 0 {
		t.Fatalf("a redirect to another host must not be followed: status %d, other host hit %d times", resp.StatusCode, elsewhere.Load())
	}

	resp, err = c.Post(safe.URL+"/same", "application/x-www-form-urlencoded", strings.NewReader("a=b"))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 204 || sawBody.Load() != "a=b" {
		t.Fatalf("a redirect within the same host should still work: %d %v", resp.StatusCode, sawBody.Load())
	}
}

func TestRedirectFromHTTPSDownToHTTPIsRefused(t *testing.T) {
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { t.Error("downgraded request arrived") }))
	defer plain.Close()
	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, plain.URL, http.StatusFound)
	}))
	defer tlsSrv.Close()
	c := tlsSrv.Client()
	c.CheckRedirect = sameHostRedirect
	resp, err := c.Get(tlsSrv.URL)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 302 {
		t.Fatalf("status %d", resp.StatusCode)
	}
}
