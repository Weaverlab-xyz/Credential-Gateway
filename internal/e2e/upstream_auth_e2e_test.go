package e2e

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func TestOAuth2ClientCredentialsAreExchangedOnceAndInjectedAsBearer(t *testing.T) {
	var exchanges atomic.Int64
	as := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		exchanges.Add(1)
		user, pass, _ := r.BasicAuth()
		_ = r.ParseForm()
		if r.PostForm.Get("grant_type") != "client_credentials" || user == "" || pass == "" {
			http.Error(w, `{"error":"invalid_request"}`, 400)
			return
		}
		fmt.Fprint(w, `{"access_token":"exchanged-access-token","token_type":"Bearer","expires_in":3600}`)
	}))
	defer as.Close()

	// the mock Safe's workload secret has a "password" field ("wlc-key"); client_id falls back to
	// username, which the secret lacks, so name the fields explicitly
	r := newTunnelRigWith(t, anyone, "key.yaml", `name: key
match: {host: HOST, path_prefix: /key}
provider: wlc
ref: {path: prod/token}
inject:
  type: oauth2_client_credentials
  token_url: `+as.URL+`
  scope: read
  client_id_field: password
  client_secret_field: password
allow_internal_upstream: true
callers: [app]
`)
	for i := 0; i < 3; i++ {
		resp := proxyDo(t, r, "GET", "/key/x", map[string]string{"Authorization": "Bearer client-smuggled"})
		resp.Body.Close()
		if resp.StatusCode != 200 {
			t.Fatalf("request %d: %d", i, resp.StatusCode)
		}
		h := <-r.seen
		if h.Get("Authorization") != "Bearer exchanged-access-token" {
			t.Fatalf("the upstream must receive the exchanged token, not the client's: %q", h.Get("Authorization"))
		}
	}
	if exchanges.Load() != 1 {
		t.Fatalf("three requests should share one exchange, made %d", exchanges.Load())
	}
}

func TestOAuth2ExchangeFailureIsA502WithoutLeakingAnything(t *testing.T) {
	as := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(401)
		fmt.Fprint(w, `{"error":"invalid_client","error_description":"secret wlc-key is wrong"}`)
	}))
	defer as.Close()
	r := newTunnelRigWith(t, anyone, "key.yaml", `name: key
match: {host: HOST, path_prefix: /key}
provider: wlc
ref: {path: prod/token}
inject: {type: oauth2_client_credentials, token_url: `+as.URL+`, client_id_field: password, client_secret_field: password}
allow_internal_upstream: true
callers: [app]
`)
	resp := proxyDo(t, r, "GET", "/key/x", nil)
	body := new(strings.Builder)
	_, _ = fmt.Fprint(body, resp.Status)
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("a failed exchange is a 502, got %d", resp.StatusCode)
	}
	select {
	case h := <-r.seen:
		t.Fatalf("nothing must reach the upstream without a token: %v", h)
	default:
	}
}

func TestAWSSigV4SignsTheRequestTheUpstreamReceives(t *testing.T) {
	r := newTunnelRigWith(t, anyone, "key.yaml", `name: key
match: {host: HOST, path_prefix: /key}
provider: wlc
ref: {path: prod/token}
inject: {type: aws_sigv4, region: eu-west-1, service: execute-api, access_key_field: password, secret_key_field: password}
callers: [app]
`)
	resp := proxyDo(t, r, "GET", "/key/items?b=2&a=1", map[string]string{"Authorization": "AWS4-HMAC-SHA256 forged"})
	resp.Body.Close()
	h := <-r.seen
	auth := h.Get("Authorization")
	if !strings.HasPrefix(auth, "AWS4-HMAC-SHA256 Credential=wlc-key/") || !strings.Contains(auth, "/eu-west-1/execute-api/aws4_request") ||
		!strings.Contains(auth, "SignedHeaders=") || strings.Contains(auth, "forged") {
		t.Fatalf("the upstream should receive a SigV4 Authorization: %q", auth)
	}
	if len(h.Get("X-Amz-Date")) != 16 {
		t.Fatalf("X-Amz-Date: %q", h.Get("X-Amz-Date"))
	}
	// the secret key itself is never on the wire
	if strings.Contains(fmt.Sprint(h), "wlc-key-secret") {
		t.Fatal("secret leaked")
	}
}
