package admin_test

import (
	"bytes"
	"encoding/json"
	"net/http"
	"testing"
)

func (e *env) loginAs(forwardedFor, token string) int {
	b, _ := json.Marshal(map[string]string{"token": token})
	req, _ := http.NewRequest("POST", e.srv.URL+"/api/login", bytes.NewReader(b))
	req.Header.Set("X-Requested-With", "ccgw")
	if forwardedFor != "" {
		req.Header.Set("X-Forwarded-For", forwardedFor)
	}
	resp, err := e.client.Do(req)
	if err != nil {
		panic(err)
	}
	resp.Body.Close()
	return resp.StatusCode
}

// Behind a trusted reverse proxy every client shares the proxy's address. The lockout must tell
// them apart, or one noisy client locks the administrator out.
func TestLoginLockoutIsPerClientBehindATrustedProxy(t *testing.T) {
	e := setupWith(t, "\ntrusted_proxies: [127.0.0.0/8]\n")
	for i := 0; i < 6; i++ {
		e.loginAs("203.0.113.9", "wrong")
	}
	if c := e.loginAs("203.0.113.9", "letmein"); c != 429 {
		t.Fatalf("the noisy client should be locked out, got %d", c)
	}
	if c := e.loginAs("198.51.100.7", "letmein"); c != 200 {
		t.Fatalf("another client behind the same proxy must still be able to sign in, got %d", c)
	}
}

// Without a trusted proxy, X-Forwarded-For is just a header anyone can send: it must not choose the lockout key.
func TestLoginLockoutIgnoresForwardedForWithoutATrustedProxy(t *testing.T) {
	e := setup(t)
	for i := 0; i < 6; i++ {
		e.loginAs("10.0.0."+string(rune('1'+i)), "wrong") // a different forged address each time
	}
	if c := e.loginAs("10.9.9.9", "letmein"); c != 429 {
		t.Fatalf("forging X-Forwarded-For must not dodge the lockout, got %d", c)
	}
}
