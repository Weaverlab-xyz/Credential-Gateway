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

	"github.com/beyondtrust-se/ccgateway/internal/provider"
	"github.com/beyondtrust-se/ccgateway/internal/provider/httpx"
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
	name, folder := ref["name"], ref["folder"]
	if path := ref["path"]; path != "" && name == "" {
		path = strings.Trim(path, "/")
		if i := strings.LastIndex(path, "/"); i >= 0 {
			folder, name = path[:i], path[i+1:]
		} else {
			name = path
		}
	}
	if name == "" {
		return nil, fmt.Errorf("workloadcreds ref needs name or path")
	}
	u := p.base + "/static/" + url.PathEscape(name)
	if folder != "" {
		u += "?folder=" + url.QueryEscape(folder)
	}

	var lastErr error
	for attempt := 0; attempt < 3; attempt++ {
		sec, retryAfter, err := p.fetch(ctx, u)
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

func (p *Provider) fetch(ctx context.Context, u string) (*provider.Secret, time.Duration, error) {
	tok, err := httpx.Secret(p.cfg, "token")
	if err != nil {
		return nil, 0, err
	}
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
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
	case http.StatusOK:
	case http.StatusNotFound:
		return nil, 0, fmt.Errorf("%w: %s", provider.ErrNotFound, apiMessage(body))
	case http.StatusUnauthorized:
		return nil, 0, fmt.Errorf("%w: %s", provider.ErrUnauthorized, apiMessage(body))
	case http.StatusForbidden:
		return nil, 0, fmt.Errorf("%w: %s", provider.ErrForbidden, apiMessage(body))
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
	return &provider.Secret{Fields: fields, ChangeMarker: out.Metadata.Version.String(), Release: provider.NopRelease}, 0, nil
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
