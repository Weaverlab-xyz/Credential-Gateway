// Package oauth2cc exchanges an OAuth 2.0 client's credentials for a short-lived access token
// (the client credentials grant, RFC 6749 section 4.4) and keeps the token until just before it
// expires, so many requests share one exchange. Tokens live only in memory.
package oauth2cc

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// Params describe one exchange. Key identifies the consumer (a connector name) in the cache.
type Params struct {
	Key          string
	TokenURL     string
	ClientID     string
	ClientSecret string
	Scope        string
	Audience     string
	AuthStyle    string // "basic" (default) or "body"
}

type entry struct {
	token   string
	expires time.Time
}

type call struct {
	done  chan struct{}
	token string
	err   error
}

// Exchanger caches tokens and makes sure one expired token causes one exchange, not one per request.
// The zero value is ready to use.
type Exchanger struct {
	// Now is the clock; nil means time.Now (tests set it).
	Now func() time.Time

	mu     sync.Mutex
	cache  map[string]entry
	flight map[string]*call
}

func (e *Exchanger) now() time.Time {
	if e.Now != nil {
		return e.Now()
	}
	return time.Now()
}

// cacheKey binds a token to the credentials that produced it, without keeping the secret: after
// the secret is rotated the old token is not reused.
func cacheKey(p Params) string {
	h := sha256.Sum256([]byte(p.TokenURL + "\x00" + p.ClientID + "\x00" + p.ClientSecret + "\x00" + p.Scope + "\x00" + p.Audience + "\x00" + p.AuthStyle))
	return p.Key + ":" + hex.EncodeToString(h[:8])
}

// skew is how long before expiry a token is treated as expired, so it does not lapse in flight.
const skew = 30 * time.Second

// defaultTTL applies when the server does not say how long the token lives.
const defaultTTL = 5 * time.Minute

// Token returns a valid access token, exchanging credentials if there is none cached.
func (e *Exchanger) Token(ctx context.Context, hc *http.Client, p Params) (string, error) {
	key := cacheKey(p)
	for {
		e.mu.Lock()
		if en, ok := e.cache[key]; ok && e.now().Before(en.expires) {
			e.mu.Unlock()
			return en.token, nil
		}
		if c, ok := e.flight[key]; ok { // someone is already exchanging: wait for them
			e.mu.Unlock()
			select {
			case <-c.done:
				if c.err != nil {
					return "", c.err
				}
				return c.token, nil
			case <-ctx.Done():
				return "", ctx.Err()
			}
		}
		c := &call{done: make(chan struct{})}
		if e.flight == nil {
			e.flight = map[string]*call{}
		}
		e.flight[key] = c
		e.mu.Unlock()

		// The exchange is not tied to this one request's context: a caller that gives up must not
		// fail the others waiting on the same exchange.
		xctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
		tok, ttl, err := exchange(xctx, hc, p)
		cancel()

		e.mu.Lock()
		delete(e.flight, key)
		if err == nil {
			if e.cache == nil {
				e.cache = map[string]entry{}
			}
			if len(e.cache) > 256 { // bounded: one entry per connector in practice
				e.cache = map[string]entry{}
			}
			e.cache[key] = entry{token: tok, expires: e.now().Add(ttl - skew)}
		}
		c.token, c.err = tok, err
		close(c.done)
		e.mu.Unlock()
		return tok, err
	}
}

// Forget drops every cached token (for example after the Safe's secret changed).
func (e *Exchanger) Forget() {
	e.mu.Lock()
	e.cache = nil
	e.mu.Unlock()
}

type tokenResponse struct {
	AccessToken string          `json:"access_token"`
	TokenType   string          `json:"token_type"`
	ExpiresIn   json.RawMessage `json:"expires_in"`
	Error       string          `json:"error"`
}

func exchange(ctx context.Context, hc *http.Client, p Params) (string, time.Duration, error) {
	form := url.Values{"grant_type": {"client_credentials"}}
	if p.Scope != "" {
		form.Set("scope", p.Scope)
	}
	if p.Audience != "" {
		form.Set("audience", p.Audience)
	}
	if p.AuthStyle == "body" {
		form.Set("client_id", p.ClientID)
		form.Set("client_secret", p.ClientSecret)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, p.TokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return "", 0, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	if p.AuthStyle != "body" {
		// RFC 6749 2.3.1: the id and secret are form-urlencoded before they are Basic-encoded
		req.SetBasicAuth(url.QueryEscape(p.ClientID), url.QueryEscape(p.ClientSecret))
	}
	resp, err := hc.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err // the URL is configuration, not news
		}
		return "", 0, fmt.Errorf("token request failed: %w", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	var tr tokenResponse
	_ = json.Unmarshal(body, &tr)
	if resp.StatusCode != http.StatusOK {
		// only the standard error code is reported: never the body, which could echo something
		code := tr.Error
		if len(code) > 64 || strings.ContainsAny(code, " \r\n\t") {
			code = ""
		}
		if code != "" {
			return "", 0, fmt.Errorf("token endpoint refused the request: HTTP %d (%s)", resp.StatusCode, code)
		}
		return "", 0, fmt.Errorf("token endpoint refused the request: HTTP %d", resp.StatusCode)
	}
	if tr.AccessToken == "" {
		return "", 0, errors.New("token endpoint answered without an access_token")
	}
	if tt := tr.TokenType; tt != "" && !strings.EqualFold(tt, "bearer") {
		return "", 0, fmt.Errorf("token endpoint returned a %q token; only Bearer is supported", tt)
	}
	ttl := defaultTTL
	if len(tr.ExpiresIn) > 0 {
		var secs float64
		if json.Unmarshal(tr.ExpiresIn, &secs) != nil {
			var s string // some servers send it as a string
			if json.Unmarshal(tr.ExpiresIn, &s) == nil {
				_, _ = fmt.Sscanf(s, "%f", &secs)
			}
		}
		if secs > 0 {
			ttl = time.Duration(secs * float64(time.Second))
		}
	}
	if ttl <= skew {
		ttl = skew + time.Second // a very short token: use it, but still once
	}
	return tr.AccessToken, ttl, nil
}
