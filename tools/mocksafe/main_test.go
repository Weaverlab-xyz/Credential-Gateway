package main

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func do(t *testing.T, ts *httptest.Server, method, path, token string) (int, string, http.Header) {
	t.Helper()
	req, _ := http.NewRequest(method, ts.URL+path, nil)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b), resp.Header
}

func TestMockSafeBehavesLikeTheSafeTheGatewayExpects(t *testing.T) {
	ts := httptest.NewServer(newServer("tok").handler())
	defer ts.Close()

	if c, _, _ := do(t, ts, "GET", "/site/s/wlc/static/x?folder=prod", ""); c != 401 {
		t.Fatalf("a missing token must be refused, got %d", c)
	}
	if c, b, _ := do(t, ts, "GET", "/site/s/wlc/session", "tok"); c != 200 || !strings.Contains(b, "valid") {
		t.Fatalf("session: %d %s", c, b)
	}
	c, b, _ := do(t, ts, "GET", "/site/s/wlc/static/x", "tok")
	if c != 200 || !strings.Contains(b, `"password":"pw-v1"`) || !strings.Contains(b, `"version":1`) {
		t.Fatalf("static secret: %d %s", c, b)
	}
	if c, b, _ := do(t, ts, "GET", "/site/s/wlc/static/x/metadata", "tok"); c != 200 || !strings.Contains(b, `"version":1`) || strings.Contains(b, "password") {
		t.Fatalf("metadata must carry the version and never the value: %d %s", c, b)
	}
	do(t, ts, "POST", "/__bump", "")
	if _, b, _ := do(t, ts, "GET", "/site/s/wlc/static/x", "tok"); !strings.Contains(b, "pw-v2") {
		t.Fatalf("after a bump the value must change: %s", b)
	}
	_, stats, _ := do(t, ts, "GET", "/__stats", "")
	var st map[string]int64
	_ = json.Unmarshal([]byte(stats), &st)
	if st["value_reads"] != 2 || st["metadata_reads"] != 1 || st["version"] != 2 {
		t.Fatalf("stats: %v", st)
	}
}

func TestMockSafeThrottlesOnDemand(t *testing.T) {
	ts := httptest.NewServer(newServer("").handler())
	defer ts.Close()
	do(t, ts, "POST", "/__throttle?seconds=30", "")
	c, _, h := do(t, ts, "GET", "/site/s/wlc/static/x", "")
	if c != 429 || h.Get("Retry-After") == "" {
		t.Fatalf("a throttled safe must answer 429 with Retry-After: %d %v", c, h)
	}
	// upstream paths are not throttled: only Safe calls are
	if c, _, _ := do(t, ts, "GET", "/echo", ""); c != 200 {
		t.Fatalf("the echo upstream must keep working while the safe is throttled: %d", c)
	}
	var st map[string]int64
	_, stats, _ := do(t, ts, "GET", "/__stats", "")
	_ = json.Unmarshal([]byte(stats), &st)
	if st["throttled"] != 1 {
		t.Fatalf("throttled responses should be counted: %v", st)
	}
}

func TestEchoShowsTheHeadersTheGatewayInjected(t *testing.T) {
	ts := httptest.NewServer(newServer("").handler())
	defer ts.Close()
	req, _ := http.NewRequest("GET", ts.URL+"/anything", nil)
	req.Header.Set("X-Key", "pw-v1")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var out struct {
		Headers map[string]string `json:"headers"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&out)
	if out.Headers["x-key"] != "pw-v1" {
		t.Fatalf("echo: %v", out)
	}
}
