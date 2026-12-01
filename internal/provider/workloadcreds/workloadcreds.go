// Package workloadcreds implements the BeyondTrust Workload Credentials provider.
//
// API (docs.beyondtrust.com/bt-docs/docs/secrets-api):
//
//	base:    https://api.beyondtrust.io/site/<site-id>/wlc
//	headers: Authorization: Bearer <PAT|JWT>, bt-wlc-api-version: 2026-04-28
//	read:    GET /static/{name}?folder=<folder>  ->  {"secret":{...},"metadata":{"version":N}}
//
// Token exchange / PAT creation is not publicly documented, so v1 reads a
// static bearer token (inline, _env or _file). The token is re-read on every
// call when sourced from a file so rotation needs no restart.
package workloadcreds

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/Weaverlab-xyz/Credential-Gateway/internal/provider"
	"github.com/Weaverlab-xyz/Credential-Gateway/internal/provider/httpx"
)

const (
	Type           = "workloadcreds"
	DefaultAPIBase = "https://api.beyondtrust.io/site"
	DefaultVersion = "2026-04-28"
)

func init() { provider.Register(Type, New) }

type Provider struct {
	name    string
	base    string
	version string
	cfg     map[string]any
	hc      *http.Client
}

// New builds the provider. Config keys: site_id (required), api_url, api_version,
// token | token_env | token_file, ca_file, insecure_skip_verify.
func New(name string, cfg map[string]any) (provider.Provider, error) {
	site := provider.Str(cfg, "site_id")
	if site == "" {
		return nil, fmt.Errorf("provider %s: site_id is required", name)
	}
	api := strings.TrimRight(provider.Str(cfg, "api_url"), "/")
	if api == "" {
		api = DefaultAPIBase
	}
	ver := provider.Str(cfg, "api_version")
	if ver == "" {
		ver = DefaultVersion
	}
	if _, err := httpx.Secret(cfg, "token"); err != nil {
		return nil, fmt.Errorf("provider %s: %w", name, err)
	}
	hc, err := httpx.NewClient(provider.Str(cfg, "ca_file"), provider.Bool(cfg, "insecure_skip_verify"))
	if err != nil {
		return nil, err
	}
	return &Provider{name: name, base: api + "/" + url.PathEscape(site) + "/wlc", version: ver, cfg: cfg, hc: hc}, nil
}

func (p *Provider) Name() string { return p.name }
func (p *Provider) Type() string { return Type }

// Get reads a static secret. Ref keys: name (required), folder (optional).
// A single "path" key like "prod/db/password" is split into folder+name.
func (p *Provider) Get(ctx context.Context, ref provider.Ref) (*provider.Secret, error) {
	name, folder, err := splitRef(ref)
	if err != nil {
		return nil, err
	}
	q := ""
	if folder != "" {
		q = "?folder=" + url.QueryEscape(folder)
	}
	method, u := http.MethodGet, p.base+"/static/"+url.PathEscape(name)+q
	if ref["kind"] == "dynamic" {
		// Dynamic secrets: each call generates a new lease; the broker caches it
		// until it expires and revokes it on shutdown.
		method, u = http.MethodPost, p.base+"/dynamic/"+url.PathEscape(name)+"/generate"+q
	}

	var lastErr error
	for attempt := 0; attempt < 3; attempt++ {
		sec, retryAfter, err := p.fetch(ctx, method, u)
		if err == nil {
			return sec, nil
		}
		lastErr = err
		if retryAfter <= 0 {
			break
		}
		select {
		case <-time.After(retryAfter):
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	return nil, lastErr
}

func (p *Provider) fetch(ctx context.Context, method, u string) (*provider.Secret, time.Duration, error) {
	tok, err := httpx.Secret(p.cfg, "token")
	if err != nil {
		return nil, 0, err
	}
	req, _ := http.NewRequestWithContext(ctx, method, u, nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("bt-wlc-api-version", p.version)
	req.Header.Set("Accept", "application/json")
	resp, err := p.hc.Do(req)
	if err != nil {
		return nil, 0, fmt.Errorf("workloadcreds request: %w", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))

	switch resp.StatusCode {
	case http.StatusOK, http.StatusCreated:
	case http.StatusNotFound:
		return nil, 0, fmt.Errorf("%w: %s", provider.ErrNotFound, apiMessage(body))
	case http.StatusUnauthorized:
		return nil, 0, fmt.Errorf("%w: %s", provider.ErrUnauthorized, apiMessage(body))
	case http.StatusForbidden:
		return nil, 0, fmt.Errorf("%w: %s", provider.ErrForbidden, apiMessage(body))
	case http.StatusBadRequest:
		// aws_permission_denied / azure_permission_denied are access problems, not malformed requests
		m := apiMessage(body)
		if strings.Contains(m, "permission_denied") {
			return nil, 0, fmt.Errorf("%w: %s", provider.ErrForbidden, m)
		}
		return nil, 0, fmt.Errorf("workloadcreds HTTP 400: %s", m)
	case http.StatusTooManyRequests:
		ra := time.Second
		if s, err := strconv.Atoi(resp.Header.Get("Retry-After")); err == nil && s > 0 && s <= 10 {
			ra = time.Duration(s) * time.Second
		}
		return nil, ra, fmt.Errorf("%w", provider.ErrRateLimited)
	default:
		return nil, 0, fmt.Errorf("workloadcreds HTTP %d: %s", resp.StatusCode, apiMessage(body))
	}

	var out struct {
		Secret   map[string]any `json:"secret"`
		Metadata struct {
			Version json.Number `json:"version"`
		} `json:"metadata"`
	}
	if err := json.Unmarshal(body, &out); err != nil {
		return nil, 0, fmt.Errorf("workloadcreds decode: %w", err)
	}
	if out.Secret == nil {
		return nil, 0, fmt.Errorf("workloadcreds response has no secret object")
	}
	fields := make(map[string]string, len(out.Secret))
	for k, v := range out.Secret {
		if s, ok := v.(string); ok {
			fields[k] = s
		} else {
			b, _ := json.Marshal(v)
			fields[k] = string(b)
		}
	}
	sec := &provider.Secret{Fields: fields, ChangeMarker: out.Metadata.Version.String(), Release: provider.NopRelease}
	if method == http.MethodPost { // dynamic: lease details live in the secret fields
		sec.CacheUntil = leaseExpiry(fields["expiration"])
		if id := fields["leaseId"]; id != "" {
			sec.Revoke = func(ctx context.Context) error { return p.revokeLease(ctx, id) }
		}
	}
	return sec, 0, nil
}

// leaseExpiry parses a lease expiration and returns when the broker should stop
// reusing it (30s early so callers never receive a nearly-dead credential). An
// unparseable or already-near expiry returns the zero time: the secret is then
// not cached and the lease is left to expire.
func leaseExpiry(v string) time.Time {
	if v == "" {
		return time.Time{}
	}
	var t time.Time
	for _, layout := range []string{time.RFC3339Nano, time.RFC3339} {
		if pt, err := time.Parse(layout, v); err == nil {
			t = pt
			break
		}
	}
	if t.IsZero() {
		if n, err := strconv.ParseInt(v, 10, 64); err == nil && n > 1e9 {
			if n > 1e12 { // milliseconds
				n /= 1000
			}
			t = time.Unix(n, 0)
		}
	}
	if t.IsZero() {
		return time.Time{}
	}
	t = t.Add(-30 * time.Second)
	if !t.After(time.Now()) {
		return time.Time{}
	}
	return t
}

// revokeLease calls DELETE /leases/id/{id}. lease_not_revocable (AWS STS) is expected and ignored.
func (p *Provider) revokeLease(ctx context.Context, id string) error {
	tok, err := httpx.Secret(p.cfg, "token")
	if err != nil {
		return err
	}
	req, _ := http.NewRequestWithContext(ctx, http.MethodDelete, p.base+"/leases/id/"+url.PathEscape(id), nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("bt-wlc-api-version", p.version)
	resp, err := p.hc.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<16))
	if resp.StatusCode == http.StatusNoContent || resp.StatusCode == http.StatusNotFound {
		return nil
	}
	if strings.Contains(apiMessage(body), "lease_not_revocable") {
		return nil
	}
	return fmt.Errorf("revoke lease: HTTP %d", resp.StatusCode)
}

// apiMessage extracts {"message","code"} without ever echoing secret material.
func apiMessage(b []byte) string {
	var e struct{ Message, Code string }
	if json.Unmarshal(b, &e) == nil && (e.Message != "" || e.Code != "") {
		return e.Code + " " + e.Message
	}
	return "no detail"
}

// Ping calls GET /session, the documented auth check.
func (p *Provider) Ping(ctx context.Context) error {
	tok, err := httpx.Secret(p.cfg, "token")
	if err != nil {
		return err
	}
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, p.base+"/session", nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("bt-wlc-api-version", p.version)
	resp, err := p.hc.Do(req)
	if err != nil {
		return fmt.Errorf("workloadcreds request: %w", err)
	}
	defer resp.Body.Close()
	io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<16))
	switch resp.StatusCode {
	case http.StatusOK:
		return nil
	case http.StatusUnauthorized:
		return fmt.Errorf("%w", provider.ErrUnauthorized)
	case http.StatusForbidden:
		return fmt.Errorf("%w", provider.ErrForbidden)
	}
	return fmt.Errorf("workloadcreds HTTP %d", resp.StatusCode)
}

// splitRef turns a ref ({name, folder} or a single {path}) into the secret's name and folder.
func splitRef(ref provider.Ref) (name, folder string, err error) {
	name, folder = ref["name"], ref["folder"]
	if path := ref["path"]; path != "" && name == "" {
		path = strings.Trim(path, "/")
		if i := strings.LastIndex(path, "/"); i >= 0 {
			folder, name = path[:i], path[i+1:]
		} else {
			name = path
		}
	}
	if name == "" {
		return "", "", fmt.Errorf("workloadcreds ref needs name or path")
	}
	return name, folder, nil
}

// Revalidate reports whether a static secret is unchanged since marker (its version),
// using GET /static/{name}/metadata, which never returns the secret value. Dynamic
// secrets are never "unchanged": every read generates a new lease.
func (p *Provider) Revalidate(ctx context.Context, ref provider.Ref, want string) (bool, error) {
	if want == "" || ref["kind"] == "dynamic" {
		return false, nil
	}
	name, folder, err := splitRef(ref)
	if err != nil {
		return false, err
	}
	u := p.base + "/static/" + url.PathEscape(name) + "/metadata"
	if folder != "" {
		u += "?folder=" + url.QueryEscape(folder)
	}
	tok, err := httpx.Secret(p.cfg, "token")
	if err != nil {
		return false, err
	}
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("bt-wlc-api-version", p.version)
	req.Header.Set("Accept", "application/json")
	resp, err := p.hc.Do(req)
	if err != nil {
		return false, fmt.Errorf("workloadcreds request: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<16))
	if resp.StatusCode != http.StatusOK {
		return false, fmt.Errorf("workloadcreds metadata HTTP %d: %s", resp.StatusCode, apiMessage(body))
	}
	var meta struct {
		Version json.Number `json:"version"`
	}
	if err := json.Unmarshal(body, &meta); err != nil || meta.Version.String() == "" {
		return false, nil // unreadable: do a full fetch
	}
	return meta.Version.String() == want, nil
}
