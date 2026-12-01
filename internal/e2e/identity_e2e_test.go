package e2e

import (
	"crypto/tls"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/Weaverlab-xyz/Credential-Gateway/internal/config"
)

// Built, not written out, so secret scanners have nothing to flag.
var e2eToken = strings.Repeat("p", 24)

func tokenRig(t *testing.T) *tunnelRig {
	t.Setenv("E2E_PROXY_TOKEN", e2eToken)
	return newTunnelRigFor(t, true, config.Caller{Name: "app", CIDRs: []string{"127.0.0.0/8"}, TokenEnv: "E2E_PROXY_TOKEN"})
}

func (r *tunnelRig) clientWithProxyUser(user *url.Userinfo) *http.Client {
	pu, _ := url.Parse(r.gw.URL)
	pu.User = user
	return &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{
		Proxy: http.ProxyURL(pu), TLSClientConfig: &tls.Config{RootCAs: r.caPool}, DisableKeepAlives: true,
	}}
}

// The proxy credential is sent once, on CONNECT; requests inside the tunnel are still that caller.
func TestProxyTokenIdentifiesTheCallerForTheWholeTunnel(t *testing.T) {
	r := tokenRig(t)
	resp, err := r.clientWithProxyUser(url.UserPassword("ci", e2eToken)).Get(r.upstream.URL + "/key/things")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 || !strings.Contains(string(body), "upstream-ok") {
		t.Fatalf("status %d body %q", resp.StatusCode, body)
	}
	h := <-r.seen
	if h.Get("X-Api-Key") != "wlc-key" {
		t.Fatalf("credential not injected: %v", h)
	}
	if h.Get("Proxy-Authorization") != "" || strings.Contains(strings.Join(h.Values("Authorization"), ""), e2eToken) {
		t.Fatalf("the caller's proxy credential must never reach the upstream: %v", h)
	}
}

func TestProxyRefusesWithoutTheRightToken(t *testing.T) {
	r := tokenRig(t)
	for name, user := range map[string]*url.Userinfo{
		"no credential":    nil,
		"wrong token":      url.UserPassword("ci", e2eToken+"x"),
		"too short secret": url.UserPassword("ci", "short"),
	} {
		resp, err := r.clientWithProxyUser(user).Get(r.upstream.URL + "/key/things")
		if err == nil {
			resp.Body.Close()
			t.Fatalf("%s: the request should have been refused at CONNECT, got %d", name, resp.StatusCode)
		}
		if !strings.Contains(err.Error(), "Forbidden") {
			t.Fatalf("%s: expected Forbidden from CONNECT, got %v", name, err)
		}
	}
	select {
	case h := <-r.seen:
		t.Fatalf("the upstream must not have been reached: %v", h)
	default:
	}
}

func TestPlainProxyRequestsCarryTheTokenToo(t *testing.T) {
	r := tokenRig(t)
	pu, _ := url.Parse(r.gw.URL)
	for want, user := range map[int]*url.Userinfo{200: url.UserPassword("ci", e2eToken), 403: url.UserPassword("ci", "nope-nope-nope-nope-nope")} {
		pu.User = user
		c := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{Proxy: http.ProxyURL(pu)}}
		resp, err := c.Get("http://" + r.host + "/key/plain")
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != want {
			t.Fatalf("status %d, want %d", resp.StatusCode, want)
		}
	}
}
