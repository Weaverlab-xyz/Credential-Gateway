package e2e

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/Weaverlab-xyz/Credential-Gateway/internal/config"
)

func proxyDo(t *testing.T, r *tunnelRig, method, path string, hdr map[string]string) *http.Response {
	t.Helper()
	pu, _ := url.Parse(r.gw.URL)
	c := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{Proxy: http.ProxyURL(pu)}}
	req, _ := http.NewRequest(method, "http://"+r.host+path, nil)
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

var anyone = config.Caller{Name: "app", CIDRs: []string{"127.0.0.0/8"}}

func TestGetOnlyConnector(t *testing.T) {
	r := newTunnelRigWith(t, anyone, "key.yaml", "name: key\nmatch: {host: HOST, path_prefix: /key, methods: [GET]}\nprovider: wlc\nref: {path: prod/token}\ninject: {type: header, header: X-Api-Key}\ncallers: [app]\n")
	get := proxyDo(t, r, "GET", "/key/x", nil)
	get.Body.Close()
	if get.StatusCode != 200 {
		t.Fatalf("GET: %d", get.StatusCode)
	}
	<-r.seen
	post := proxyDo(t, r, "POST", "/key/x", nil)
	post.Body.Close()
	if post.StatusCode != http.StatusForbidden {
		t.Fatalf("POST must be refused with the same 403 as an unknown destination, got %d", post.StatusCode)
	}
	select {
	case h := <-r.seen:
		t.Fatalf("a refused method must not reach the upstream: %v", h)
	default:
	}
}

func TestHeaderRulesAndResponseScrubbing(t *testing.T) {
	r := newTunnelRigWith(t, anyone, "key.yaml", `name: key
match: {host: HOST, path_prefix: /key}
provider: wlc
ref: {path: prod/token}
inject: {type: header, header: X-Api-Key}
callers: [app]
request_headers:
  set: {X-Team: billing}
  remove: [Cookie, X-Forwarded-For]
strip_response_headers: [Server]
`)
	// the upstream echoes the credential in a response header, and sets a Server header
	r.upstream.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		r.seen <- req.Header.Clone()
		w.Header().Set("X-Debug", "received "+req.Header.Get("X-Api-Key"))
		w.Header().Set("Server", "internal-nginx")
		w.Header().Set("X-Request-Seen", "yes")
	})
	resp := proxyDo(t, r, "GET", "/key/x", map[string]string{"Cookie": "s=1", "X-Forwarded-For": "1.2.3.4", "X-Team": "forged"})
	resp.Body.Close()
	h := <-r.seen
	if h.Get("X-Api-Key") != "wlc-key" || h.Get("X-Team") != "billing" || h.Get("Cookie") != "" || h.Get("X-Forwarded-For") != "" {
		t.Fatalf("request shaping: %v", h)
	}
	if resp.Header.Get("X-Debug") != "" || strings.Contains(strings.Join(resp.Header.Values("X-Debug"), ""), "wlc-key") {
		t.Fatalf("a response header that echoes the credential must be removed: %v", resp.Header)
	}
	if resp.Header.Get("Server") != "" || resp.Header.Get("X-Request-Seen") != "yes" {
		t.Fatalf("strip_response_headers removes only what is listed: %v", resp.Header)
	}
}

func TestMethodsCanSelectDifferentCredentials(t *testing.T) {
	r := newTunnelRigWith(t, anyone, "key.yaml", "name: read\nmatch: {host: HOST, methods: [GET]}\nprovider: wlc\nref: {path: prod/token}\ninject: {type: header, header: X-Read}\ncallers: [app]\n",
		"write.yaml", "name: write\nmatch: {host: HOST, methods: [POST]}\nprovider: wlc\nref: {path: prod/token}\ninject: {type: header, header: X-Write}\ncallers: [app]\n")
	g := proxyDo(t, r, "GET", "/a", nil)
	g.Body.Close()
	if h := <-r.seen; h.Get("X-Read") == "" || h.Get("X-Write") != "" {
		t.Fatalf("GET should use the read connector: %v", h)
	}
	p := proxyDo(t, r, "POST", "/a", nil)
	p.Body.Close()
	if h := <-r.seen; h.Get("X-Write") == "" || h.Get("X-Read") != "" {
		t.Fatalf("POST should use the write connector: %v", h)
	}
}

// The real transport refuses a loopback destination unless the connector opts in.
func TestInternalUpstreamIsRefusedByDefault(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("reached")) }))
	defer up.Close()
	r := newTunnelRigReal(t, anyone, strings.TrimPrefix(up.URL, "http://"), false)
	resp := proxyDo(t, r, "GET", "/key/x", nil)
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("a loopback upstream must be refused, got %d", resp.StatusCode)
	}
	r = newTunnelRigReal(t, anyone, strings.TrimPrefix(up.URL, "http://"), true)
	resp = proxyDo(t, r, "GET", "/key/x", nil)
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("allow_internal_upstream must permit it, got %d", resp.StatusCode)
	}
}

func TestResponseBodyScrubbingRemovesAnEchoedCredential(t *testing.T) {
	r := newTunnelRigWith(t, anyone, "key.yaml", `name: key
match: {host: HOST, path_prefix: /key}
provider: wlc
ref: {path: prod/token}
inject: {type: header, header: X-Api-Key}
callers: [app]
scrub_response_body: true
scrub_max_bytes: 1000
`)
	r.upstream.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		r.seen <- req.Header.Clone()
		switch req.URL.Path {
		case "/key/big":
			_, _ = w.Write([]byte(strings.Repeat("x", 5000)))
		default:
			w.Header().Set("Etag", `"abc"`)
			_, _ = w.Write([]byte(`{"error":"bad key ` + req.Header.Get("X-Api-Key") + `","ok":false}`))
		}
	})
	resp := proxyDo(t, r, "GET", "/key/x", nil)
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	<-r.seen
	if strings.Contains(string(b), "wlc-key") || !strings.Contains(string(b), "[REDACTED]") || !strings.Contains(string(b), `"ok":false`) {
		t.Fatalf("the credential must be removed from the body, and nothing else: %q", b)
	}
	if resp.ContentLength != int64(len(b)) || resp.Header.Get("Etag") != "" {
		t.Fatalf("length and validators must describe the rewritten body: len %d header %d etag %q", len(b), resp.ContentLength, resp.Header.Get("Etag"))
	}
	// a body that cannot be scanned in full is refused, never passed on
	big := proxyDo(t, r, "GET", "/key/big", nil)
	big.Body.Close()
	<-r.seen
	if big.StatusCode != http.StatusBadGateway {
		t.Fatalf("an oversized response must not be passed on unscanned, got %d", big.StatusCode)
	}
}
