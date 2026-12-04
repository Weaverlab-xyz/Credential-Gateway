// Package beyondinsight is the shared REST client for BeyondInsight-hosted
// safes (Password Safe and Secrets Safe). It handles both auth modes:
//
//	apikey: POST /Auth/SignAppin with "Authorization: PS-Auth key=<key>; runas=<user>;"
//	        (session cookie), optional "; pwd=[<pwd>]" for RunAs password.
//	oauth:  POST /Auth/connect/token (client_credentials) -> Bearer token.
package beyondinsight

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/Weaverlab-xyz/Credential-Gateway/internal/provider"
	"github.com/Weaverlab-xyz/Credential-Gateway/internal/provider/httpx"
)

// MaxBody caps any response; Secrets Safe files are limited to 5 MB by the safe.
const MaxBody = 6 << 20

type Client struct {
	base string // https://host/BeyondTrust/api/public/v3
	cfg  map[string]any
	hc   *http.Client
	mode string

	mu      sync.Mutex
	bearer  string
	expires time.Time
	authed  bool
	gen     int // counts logins, so a failure can tell whether someone has already logged in again
}

// NewClient config keys: base_url (required, up to host or full /api/public/v3),
// auth (apikey|oauth, default apikey), api_key|_env|_file, runas, runas_password*,
// client_id, client_secret*, ca_file, insecure_skip_verify.
func NewClient(name string, cfg map[string]any) (*Client, error) {
	b := strings.TrimRight(provider.Str(cfg, "base_url"), "/")
	if b == "" {
		return nil, fmt.Errorf("provider %s: base_url is required", name)
	}
	if !strings.Contains(b, "/api/public/") {
		b += "/BeyondTrust/api/public/v3"
	}
	mode := provider.Str(cfg, "auth")
	if mode == "" {
		mode = "apikey"
	}
	switch mode {
	case "apikey":
		if _, err := httpx.Secret(cfg, "api_key"); err != nil {
			return nil, fmt.Errorf("provider %s: %w", name, err)
		}
		if provider.Str(cfg, "runas") == "" {
			return nil, fmt.Errorf("provider %s: runas is required for apikey auth", name)
		}
	case "oauth":
		if provider.Str(cfg, "client_id") == "" {
			return nil, fmt.Errorf("provider %s: client_id is required for oauth", name)
		}
		if _, err := httpx.Secret(cfg, "client_secret"); err != nil {
			return nil, fmt.Errorf("provider %s: %w", name, err)
		}
	default:
		return nil, fmt.Errorf("provider %s: auth must be apikey or oauth", name)
	}
	hc, err := httpx.NewClient(provider.Str(cfg, "ca_file"), provider.Bool(cfg, "insecure_skip_verify"))
	if err != nil {
		return nil, err
	}
	jar, _ := cookiejar.New(nil)
	hc.Jar = jar
	return &Client{base: b, cfg: cfg, hc: hc, mode: mode}, nil
}

// validLocked reports whether the current login can be used. The caller holds c.mu.
func (c *Client) validLocked() bool {
	return c.authed && (c.mode == "apikey" || time.Now().Before(c.expires))
}

// login signs in. seen is the login generation the caller found to be bad (or missing): if another
// goroutine has signed in since, that login is used instead of making another, which would stampede the
// Safe when many requests find the session gone at once and, for API-key sessions, could invalidate the
// session another request is using.
func (c *Client) login(ctx context.Context, seen int) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.gen != seen && c.validLocked() {
		return nil
	}
	switch c.mode {
	case "apikey":
		key, err := httpx.Secret(c.cfg, "api_key")
		if err != nil {
			return err
		}
		h := fmt.Sprintf("PS-Auth key=%s; runas=%s;", key, provider.Str(c.cfg, "runas"))
		if pw, err := httpx.Secret(c.cfg, "runas_password"); err == nil {
			h += fmt.Sprintf(" pwd=[%s];", pw)
		}
		// Personal Access Token factor (Pathfinder). Only valid when the factor
		// is enabled on the API registration.
		if pat, err := httpx.Secret(c.cfg, "pat"); err == nil {
			h += fmt.Sprintf(" token=%s;", pat)
		}
		req, _ := http.NewRequestWithContext(ctx, http.MethodPost, c.base+"/Auth/SignAppin", nil)
		req.Header.Set("Authorization", h)
		resp, err := c.hc.Do(req)
		if err != nil {
			return fmt.Errorf("SignAppin: %w", err)
		}
		defer resp.Body.Close()
		io.Copy(io.Discard, resp.Body)
		if resp.StatusCode != http.StatusOK {
			return fmt.Errorf("%w: SignAppin HTTP %d", provider.ErrUnauthorized, resp.StatusCode)
		}
	case "oauth":
		secret, err := httpx.Secret(c.cfg, "client_secret")
		if err != nil {
			return err
		}
		tokenURL := strings.Split(c.base, "/api/public/")[0] + "/Auth/connect/token"
		form := url.Values{"grant_type": {"client_credentials"}, "client_id": {provider.Str(c.cfg, "client_id")}, "client_secret": {secret}}
		req, _ := http.NewRequestWithContext(ctx, http.MethodPost, tokenURL, strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		resp, err := c.hc.Do(req)
		if err != nil {
			return fmt.Errorf("oauth token: %w", err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			io.Copy(io.Discard, resp.Body)
			return fmt.Errorf("%w: token HTTP %d", provider.ErrUnauthorized, resp.StatusCode)
		}
		var t struct {
			AccessToken string `json:"access_token"`
			ExpiresIn   int    `json:"expires_in"`
		}
		if err := json.NewDecoder(resp.Body).Decode(&t); err != nil || t.AccessToken == "" {
			return fmt.Errorf("%w: bad token response", provider.ErrUnauthorized)
		}
		c.bearer = t.AccessToken
		// Renew a little before the token ends, but never so early that a short-lived token is useless
		// (a token with expires_in under 30 seconds used to count as already expired on every call).
		ttl := time.Duration(t.ExpiresIn) * time.Second
		if ttl <= 0 {
			ttl = 5 * time.Minute
		}
		skew := 30 * time.Second
		if skew > ttl/2 {
			skew = ttl / 2
		}
		c.expires = time.Now().Add(ttl - skew)
	}
	c.authed = true
	c.gen++
	return nil
}

func (c *Client) ensureAuth(ctx context.Context) error {
	c.mu.Lock()
	ok, seen := c.validLocked(), c.gen
	c.mu.Unlock()
	if ok {
		return nil
	}
	return c.login(ctx, seen)
}

// Do sends an authenticated request, re-authenticating once on 401. The raw
// body and status are returned; HTTP errors are mapped by MapStatus.
func (c *Client) Do(ctx context.Context, method, path string, body any) (int, []byte, error) {
	if err := c.ensureAuth(ctx); err != nil {
		return 0, nil, err
	}
	for attempt := 0; ; attempt++ {
		var rdr io.Reader
		if body != nil {
			b, _ := json.Marshal(body)
			rdr = bytes.NewReader(b)
		}
		req, _ := http.NewRequestWithContext(ctx, method, c.base+path, rdr)
		req.Header.Set("Accept", "application/json")
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		c.mu.Lock()
		if c.bearer != "" {
			req.Header.Set("Authorization", "Bearer "+c.bearer)
		}
		used := c.gen // the login this request relies on
		c.mu.Unlock()
		resp, err := c.hc.Do(req)
		if err != nil {
			return 0, nil, err
		}
		b, _ := io.ReadAll(io.LimitReader(resp.Body, MaxBody))
		resp.Body.Close()
		if resp.StatusCode == http.StatusTooManyRequests {
			return 429, nil, &provider.RateLimitError{RetryAfter: provider.ParseRetryAfter(resp.Header.Get("Retry-After"), time.Now())}
		}
		if resp.StatusCode == http.StatusUnauthorized && attempt == 0 {
			c.mu.Lock()
			if c.gen == used { // nobody has renewed the login since this request was sent
				c.authed = false
			}
			c.mu.Unlock()
			if err := c.login(ctx, used); err != nil {
				return 0, nil, err
			}
			continue
		}
		return resp.StatusCode, b, nil
	}
}

// MapStatus converts non-2xx statuses to provider sentinel errors.
// StatusError is MapStatus for a response whose body is at hand. Password Safe explains a refusal in the
// body ("this request must be approved first", "already requested"); that explanation is kept, clipped, so
// whoever investigates sees it in the audit log. Error bodies never carry the credential.
func StatusError(what string, status int, body []byte) error {
	if status >= 200 && status < 300 {
		return nil
	}
	msg := bodyMessage(body)
	if msg != "" && approvalWords.MatchString(msg) && (status == 400 || status == 403 || status == 409 || status == 423) {
		return fmt.Errorf("%w: %s: %s", provider.ErrApprovalPending, what, msg)
	}
	err := MapStatus(what, status)
	if msg != "" {
		return fmt.Errorf("%w: %s", err, msg)
	}
	return err
}

var approvalWords = regexp.MustCompile(`(?i)approv|pending`)

// bodyMessage extracts a short printable message from a JSON error body ({"Message": ...} or a string).
func bodyMessage(body []byte) string {
	var obj struct {
		Message string `json:"Message"`
		Lower   string `json:"message"`
	}
	msg := ""
	if json.Unmarshal(body, &obj) == nil {
		msg = obj.Message + obj.Lower
	} else {
		var s string
		if json.Unmarshal(body, &s) == nil {
			msg = s
		}
	}
	msg = strings.Map(func(r rune) rune {
		if r < 32 || r == 127 {
			return ' '
		}
		return r
	}, strings.TrimSpace(msg))
	if len(msg) > 200 {
		msg = msg[:200] + "..."
	}
	return msg
}

func MapStatus(what string, status int) error {
	switch {
	case status >= 200 && status < 300:
		return nil
	case status == 401:
		return fmt.Errorf("%w: %s", provider.ErrUnauthorized, what)
	case status == 403:
		return fmt.Errorf("%w: %s", provider.ErrForbidden, what)
	case status == 404:
		return fmt.Errorf("%w: %s", provider.ErrNotFound, what)
	case status == 429:
		return fmt.Errorf("%w: %s", provider.ErrRateLimited, what)
	}
	return fmt.Errorf("%s: HTTP %d", what, status)
}

// Ping authenticates and calls a cheap read-only endpoint, so a bad token or
// missing permission shows up here rather than at first use.
func (c *Client) Ping(ctx context.Context) error {
	c.mu.Lock()
	seen := c.gen
	c.authed = false // a test must prove a fresh sign-in works, not reuse an old one
	c.mu.Unlock()
	if err := c.login(ctx, seen); err != nil {
		return err
	}
	st, _, err := c.Do(ctx, "GET", "/ManagedAccounts?limit=1", nil)
	if err != nil {
		return err
	}
	if st == http.StatusNotFound { // reachable and authenticated; nothing listed
		return nil
	}
	return MapStatus("verify access (GET /ManagedAccounts)", st)
}
