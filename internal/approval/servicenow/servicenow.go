// Package servicenow is an approval.Approver that keeps the approval in ServiceNow, so it works across
// gateway replicas and restarts: nothing is remembered here beyond a few seconds of answers.
//
// For each caller, verified actor and target the gateway finds the newest record whose correlation_id is a
// key derived from those three, or opens one. The record's approval field is the decision: approved lets the
// request through for the grant time (counted from the record's last update), rejected refuses it for a
// cool-off, anything else means a person has not decided yet. When an approval has run out, the next request
// opens a new record. Anything that goes wrong asking ServiceNow refuses the request.
package servicenow

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/Weaverlab-xyz/Credential-Gateway/internal/approval"
	"github.com/Weaverlab-xyz/Credential-Gateway/internal/config"
	"github.com/Weaverlab-xyz/Credential-Gateway/internal/provider/httpx"
)

const (
	pollEvery     = 10 * time.Second // how long a "waiting" or "rejected" answer is reused
	approvedEvery = 30 * time.Second // how long an "approved" answer is reused before ServiceNow is asked again
	maxCached     = 5000
	timeFormat    = "2006-01-02 15:04:05" // ServiceNow's UTC timestamp format
)

// Client asks one ServiceNow instance.
type Client struct {
	cfg     config.Approver
	hc      *http.Client
	field   string
	approve string
	reject  string
	cooloff time.Duration
	// Now is the clock (tests set it).
	Now func() time.Time

	mu       sync.Mutex
	cache    map[string]cached
	inflight map[string]chan struct{}
}

type cached struct {
	dec     approval.Decision
	expires time.Time
}

// New builds a client from an approvers entry.
func New(cfg config.Approver) (*Client, error) {
	hc, err := httpx.NewClient(cfg.CAFile, false)
	if err != nil {
		return nil, fmt.Errorf("approver %s: %w", cfg.Name, err)
	}
	hc.Timeout = 10 * time.Second
	c := &Client{cfg: cfg, hc: hc, field: cfg.ApprovalField, approve: cfg.ApprovedValue, reject: cfg.RejectedValue,
		cache: map[string]cached{}, inflight: map[string]chan struct{}{}}
	if c.field == "" {
		c.field = "approval"
	}
	if c.approve == "" {
		c.approve = "approved"
	}
	if c.reject == "" {
		c.reject = "rejected"
	}
	c.cooloff = 15 * time.Minute
	if d, set, _ := config.ParseCacheDuration(cfg.DenyCooloff); set {
		c.cooloff = d
	}
	return c, nil
}

func (c *Client) now() time.Time {
	if c.Now != nil {
		return c.Now()
	}
	return time.Now()
}

// Key is the correlation id of the request for one caller, actor and target.
func Key(i approval.Info) string {
	h := sha256.Sum256([]byte(i.Caller + "\x00" + i.Subject + "\x00" + i.Target))
	return "gw-" + hex.EncodeToString(h[:16])
}

type record struct {
	Number  string
	State   string
	Updated time.Time
	UpdOK   bool
}

// Decide implements approval.Approver.
func (c *Client) Decide(ctx context.Context, info approval.Info) approval.Decision {
	key := Key(info)
	for {
		c.mu.Lock()
		if e, ok := c.cache[key]; ok && c.now().Before(e.expires) {
			c.mu.Unlock()
			return e.dec
		}
		if wait, busy := c.inflight[key]; busy {
			c.mu.Unlock()
			select { // one call per key at a time; the others use its answer
			case <-wait:
				continue
			case <-ctx.Done():
				return unavailable("request cancelled while waiting for ServiceNow")
			}
		}
		done := make(chan struct{})
		c.inflight[key] = done
		c.mu.Unlock()

		dec, ttl := c.decide(ctx, key, info)

		c.mu.Lock()
		delete(c.inflight, key)
		if ttl > 0 {
			if len(c.cache) >= maxCached {
				c.cache = map[string]cached{}
			}
			c.cache[key] = cached{dec: dec, expires: c.now().Add(ttl)}
		}
		c.mu.Unlock()
		close(done)
		return dec
	}
}

func unavailable(why string) approval.Decision {
	return approval.Decision{Unavailable: true, Detail: why}
}

// decide asks ServiceNow. The returned duration is how long the answer may be reused (0 = not at all).
func (c *Client) decide(ctx context.Context, key string, info approval.Info) (approval.Decision, time.Duration) {
	rec, err := c.latest(ctx, key)
	if err != nil {
		return unavailable("ServiceNow: " + err.Error()), 0
	}
	grant := info.Policy.GrantTTL
	if grant <= 0 {
		grant = 15 * time.Minute
	}
	if grant > approval.MaxGrantLife {
		grant = approval.MaxGrantLife
	}
	now := c.now()
	if rec != nil {
		switch {
		case strings.EqualFold(rec.State, c.approve):
			if !rec.UpdOK {
				return unavailable("ServiceNow: record " + rec.Number + " has no readable update time, so its approval cannot be timed"), 0
			}
			if now.Sub(rec.Updated) < grant {
				return approval.Decision{Allowed: true, GrantID: rec.Number, Approver: "servicenow:" + rec.Number}, approvedEvery
			}
			// the approval has run out: ask again below
		case strings.EqualFold(rec.State, c.reject):
			if !rec.UpdOK || now.Sub(rec.Updated) < c.cooloff {
				return approval.Decision{Denied: true, PendingID: rec.Number}, pollEvery
			}
		case strings.EqualFold(rec.State, "cancelled"):
			// withdrawn: ask again below
		default:
			return approval.Decision{PendingID: rec.Number}, pollEvery
		}
	}
	number, err := c.create(ctx, key, info, grant)
	if err != nil {
		return unavailable("ServiceNow: " + err.Error()), 0
	}
	return approval.Decision{PendingID: number}, pollEvery
}

func (c *Client) do(ctx context.Context, method string, q url.Values, body any) ([]byte, error) {
	u := strings.TrimRight(c.cfg.URL, "/") + "/api/now/table/" + c.cfg.Table
	if len(q) > 0 {
		u += "?" + q.Encode()
	}
	var rdr io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		rdr = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, u, rdr)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if err := c.authorize(req); err != nil {
		return nil, err
	}
	resp, err := c.hc.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%s: %s", method, scrubURL(err))
	}
	defer func() { _ = resp.Body.Close() }()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("%s: HTTP %d", method, resp.StatusCode)
	}
	return b, nil
}

// scrubURL keeps the failure reason without the instance address or query.
func scrubURL(err error) string {
	var ue *url.Error
	if errors.As(err, &ue) {
		return ue.Err.Error()
	}
	return err.Error()
}

// authorize reads the credential fresh, so rotating it needs no restart.
func (c *Client) authorize(req *http.Request) error {
	if c.cfg.TokenEnv != "" || c.cfg.TokenFile != "" {
		t, err := secret(c.cfg.TokenEnv, c.cfg.TokenFile)
		if err != nil {
			return err
		}
		req.Header.Set("Authorization", "Bearer "+t)
		return nil
	}
	p, err := secret(c.cfg.PasswordEnv, c.cfg.PasswordFile)
	if err != nil {
		return err
	}
	req.SetBasicAuth(c.cfg.User, p)
	return nil
}

func secret(env, file string) (string, error) {
	if env != "" {
		v := strings.TrimSpace(os.Getenv(env))
		if v == "" {
			return "", fmt.Errorf("environment variable %s is empty", env)
		}
		return v, nil
	}
	b, err := os.ReadFile(file) //nolint:gosec // operator-supplied path
	if err != nil {
		return "", errors.New("cannot read the credential file")
	}
	v := strings.TrimSpace(string(b))
	if v == "" {
		return "", errors.New("the credential file is empty")
	}
	return v, nil
}

// latest returns the newest record for the key, or nil.
func (c *Client) latest(ctx context.Context, key string) (*record, error) {
	q := url.Values{}
	q.Set("sysparm_query", "correlation_id="+key+"^ORDERBYDESCsys_created_on")
	q.Set("sysparm_limit", "1")
	q.Set("sysparm_fields", "number,"+c.field+",sys_updated_on")
	b, err := c.do(ctx, http.MethodGet, q, nil)
	if err != nil {
		return nil, err
	}
	var out struct {
		Result []map[string]any `json:"result"`
	}
	if err := json.Unmarshal(b, &out); err != nil {
		return nil, errors.New("unreadable answer")
	}
	if len(out.Result) == 0 {
		return nil, nil
	}
	r := out.Result[0]
	rec := &record{Number: str(r["number"]), State: str(r[c.field])}
	if t, err := time.ParseInLocation(timeFormat, str(r["sys_updated_on"]), time.UTC); err == nil {
		rec.Updated, rec.UpdOK = t, true
	}
	if rec.Number == "" {
		rec.Number = "unnumbered record"
	}
	return rec, nil
}

// create opens a request and returns its number.
func (c *Client) create(ctx context.Context, key string, info approval.Info, grant time.Duration) (string, error) {
	body := map[string]any{}
	for k, v := range c.cfg.Fields {
		body[k] = v
	}
	body["correlation_id"] = key
	body[c.field] = "requested"
	body["short_description"] = text("Credential Gateway: approve "+info.Target+" for "+who(info), 160)
	body["description"] = text(describe(info, grant), 1500)
	b, err := c.do(ctx, http.MethodPost, nil, body)
	if err != nil {
		return "", err
	}
	var out struct {
		Result map[string]any `json:"result"`
	}
	if err := json.Unmarshal(b, &out); err != nil || out.Result == nil {
		return "", errors.New("unreadable answer to the new request")
	}
	if n := str(out.Result["number"]); n != "" {
		return n, nil
	}
	return "new request", nil
}

func who(i approval.Info) string {
	if i.Subject != "" {
		return i.Caller + " (" + i.Subject + ")"
	}
	return i.Caller
}

func describe(i approval.Info, grant time.Duration) string {
	var b strings.Builder
	b.WriteString("A workload asked the Credential Gateway for a credential that needs approval.\n\n")
	b.WriteString("Caller: " + i.Caller + "\n")
	if i.Subject != "" {
		b.WriteString("Verified identity: " + i.Subject + "\n")
	}
	b.WriteString("Credential: " + i.Target + "\n")
	if i.Reason != "" {
		b.WriteString("Reason it gave (not verified): " + i.Reason + "\n")
	}
	b.WriteString("Approving lets this caller and identity use it for up to " + grant.String() + ".\n")
	return b.String()
}

// text strips control characters and clips, because some of it is chosen by whoever sent the request.
func text(s string, max int) string {
	s = strings.Map(func(r rune) rune {
		if r == '\n' {
			return r
		}
		if r < 32 || r == 127 {
			return ' '
		}
		return r
	}, s)
	if len(s) > max {
		s = s[:max] + "..."
	}
	return s
}

func str(v any) string {
	switch x := v.(type) {
	case string:
		return x
	case map[string]any: // a reference field
		if s, ok := x["value"].(string); ok {
			return s
		}
	}
	return ""
}
