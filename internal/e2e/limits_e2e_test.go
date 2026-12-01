package e2e

import (
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Weaverlab-xyz/Credential-Gateway/internal/ccp"
	"github.com/Weaverlab-xyz/Credential-Gateway/internal/config"
	"github.com/Weaverlab-xyz/Credential-Gateway/internal/limits"
	"net/http/httptest"
)

func plainProxyGet(t *testing.T, r *tunnelRig, path string) *http.Response {
	t.Helper()
	pu, _ := url.Parse(r.gw.URL)
	c := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{Proxy: http.ProxyURL(pu)}}
	resp, err := c.Get("http://" + r.host + path)
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

func TestConnectorRateLimitRefusesFastWithoutReachingTheUpstream(t *testing.T) {
	r := newTunnelRigFor(t, false, config.Caller{Name: "app", CIDRs: []string{"127.0.0.0/8"}},
		"limits: {rps: 1, burst: 1}\n")
	first := plainProxyGet(t, r, "/key/a")
	first.Body.Close()
	if first.StatusCode != 200 {
		t.Fatalf("first request: %d", first.StatusCode)
	}
	second := plainProxyGet(t, r, "/key/b")
	second.Body.Close()
	if second.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("second request should be limited, got %d", second.StatusCode)
	}
	if ra, _ := strconv.Atoi(second.Header.Get("Retry-After")); ra < 1 {
		t.Fatalf("a limited request must say when to retry: %q", second.Header.Get("Retry-After"))
	}
	<-r.seen // the first
	select {
	case h := <-r.seen:
		t.Fatalf("the limited request must never reach the upstream: %v", h)
	default:
	}
}

func TestRequestBodyLimit(t *testing.T) {
	r := newTunnelRigFor(t, false, config.Caller{Name: "app", CIDRs: []string{"127.0.0.0/8"}},
		"limits: {max_request_bytes: 10}\n")
	pu, _ := url.Parse(r.gw.URL)
	c := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{Proxy: http.ProxyURL(pu)}}
	post := func(body string) int {
		resp, err := c.Post("http://"+r.host+"/key/up", "text/plain", strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		_, _ = io.Copy(io.Discard, resp.Body)
		return resp.StatusCode
	}
	if got := post("0123456789"); got != 200 {
		t.Fatalf("a body at the limit is fine, got %d", got)
	}
	<-r.seen
	if got := post(strings.Repeat("x", 100)); got != http.StatusRequestEntityTooLarge {
		t.Fatalf("an oversized body must be refused with 413, got %d", got)
	}
	select {
	case h := <-r.seen:
		t.Fatalf("an oversized request must not reach the upstream: %v", h)
	default:
	}
}

func TestLimitsDoNotApplyToStrangers(t *testing.T) {
	// a caller that is not allowed gets the same 403 as ever and must not use up the budget
	r := newTunnelRigFor(t, false, config.Caller{Name: "app", CIDRs: []string{"192.0.2.0/24"}},
		"limits: {rps: 1, burst: 1}\n")
	for i := 0; i < 3; i++ {
		resp := plainProxyGet(t, r, "/key/a")
		resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("request %d: want 403 for a caller that is not allowed, got %d", i, resp.StatusCode)
		}
	}
}

func TestCCPCallerRateLimit(t *testing.T) {
	rg := setup(t)
	h := &ccp.Handler{Cfg: rg.cfg, Broker: rg.br, Audit: rg.al,
		CallerLimit: limits.New(limits.Config{CallerRPS: 1, CallerBurst: 1}, 1)}
	srv := httptest.NewServer(h.Routes())
	defer srv.Close()
	get := func() (int, http.Header, map[string]any) {
		resp, err := http.Get(srv.URL + "/AIMWebService/api/Accounts?AppID=billing&Safe=Prod&Object=db")
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var m map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&m)
		return resp.StatusCode, resp.Header, m
	}
	if code, _, _ := get(); code != 200 {
		t.Fatalf("first: %d", code)
	}
	code, hdr, m := get()
	if code != http.StatusTooManyRequests || m["ErrorCode"] != ccp.CodeRateLimited || hdr.Get("Retry-After") == "" {
		t.Fatalf("second should be limited with CCGW005 and Retry-After: %d %v", code, m)
	}
	if _, err := os.Stat(rg.log); err != nil {
		t.Fatal(err)
	}
}
