package proxy

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"

	"github.com/Weaverlab-xyz/Credential-Gateway/internal/audit"
	"github.com/Weaverlab-xyz/Credential-Gateway/internal/connector"
	"github.com/Weaverlab-xyz/Credential-Gateway/internal/identity"
	"github.com/Weaverlab-xyz/Credential-Gateway/internal/metrics"
	"github.com/Weaverlab-xyz/Credential-Gateway/internal/reqid"
)

// The reverse-proxy entry point. A client that cannot use a forward proxy (an MCP client, which is given a
// URL and a header) calls https://<gateway><connector's reverse.path>/<rest> with its own gateway identity;
// the request is then rewritten to name the connector's upstream and goes through the same checks, limits,
// approval, credential injection and audit as a forward-proxy request.

type reverseRequest struct {
	c            *connector.Connector
	publicPath   string // the path the client asked for
	publicScheme string
	publicHost   string
	touch        func() // called when bytes move, to restart the idle timer
	hadToken     bool   // the client sent an Authorization header
}

// wellKnownPRM is where OAuth protected-resource metadata (RFC 9728) is served: the well-known prefix, then the
// connector's public path.
const wellKnownPRM = "/.well-known/oauth-protected-resource"

// serveResourceMetadata answers a metadata request for a connector that opted in to OAuth discovery. Anything
// else, including every other /.well-known path, gets the same refusal as an unknown path.
func (h *Handler) serveResourceMetadata(w http.ResponseWriter, r *http.Request, refuse func(int, string)) {
	o := h.Cfg.Reverse.OAuth
	p := strings.TrimPrefix(r.URL.Path, wellKnownPRM)
	c, rest := h.Connectors.FindReverse(p, http.MethodGet)
	var base string
	ok := o != nil
	if ok {
		base, ok = o.BaseFor(r.Host)
	}
	if !ok || c == nil || !c.Reverse.OAuth || rest != "" || (r.Method != http.MethodGet && r.Method != http.MethodHead) {
		refuse(http.StatusForbidden, "no resource metadata for this path")
		return
	}
	doc := map[string]any{
		"resource":                 base + c.Reverse.Path,
		"authorization_servers":    o.AuthorizationServers,
		"bearer_methods_supported": []string{"header"},
	}
	if len(o.Scopes) > 0 {
		doc["scopes_supported"] = o.Scopes
	}
	metrics.Default.Inc("ccgateway_oauth_metadata_total", "connector", c.Name)
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "public, max-age=300")
	_ = json.NewEncoder(w).Encode(doc)
}

// challenge answers a client that could not be identified on a connector with OAuth discovery: where to sign in.
func (rv *reverseRequest) challenge(w http.ResponseWriter, base string) {
	v := `Bearer resource_metadata="` + base + wellKnownPRM + rv.c.Reverse.Path + `"`
	if rv.hadToken {
		v += `, error="invalid_token"`
	}
	w.Header().Set("WWW-Authenticate", v)
	deny(w, http.StatusUnauthorized, "sign in to use this destination")
}

// Why a reverse request ended, carried as the cause of its context.
var (
	errMaxLife = errors.New("the time limit for one request was reached")
	errIdle    = errors.New("no bytes moved for too long")
	errRevoked = errors.New("the caller was revoked or expired")
)

// endReason names how a reverse request ended, for metrics and the audit log.
func endReason(ctx context.Context) string {
	if ctx.Err() == nil {
		return "completed"
	}
	switch c := context.Cause(ctx); {
	case errors.Is(c, errMaxLife):
		return "max_life"
	case errors.Is(c, errIdle):
		return "idle"
	case errors.Is(c, errRevoked):
		return "revoked"
	}
	return "client_gone"
}

var reasonText = map[string]string{
	"max_life": "the time limit for one request was reached",
	"idle":     "no bytes moved for too long",
	"revoked":  "the caller was revoked or expired",
}

// ServeReverse serves a request on the reverse-proxy listener.
func (h *Handler) ServeReverse(w http.ResponseWriter, r *http.Request) {
	rid := reqid.ID(r)
	w.Header().Set(reqid.Header, rid)
	ev := audit.Event{Kind: "proxy", RequestID: rid, Ref: map[string]string{"mode": "reverse", "path": r.URL.Path, "method": r.Method}, Asserted: identity.Asserted(r, h.Cfg.AuditHeaders)}
	refuse := func(status int, detail string) {
		ev.Outcome, ev.Detail = "denied", detail
		h.Audit.Log(ev)
		deny(w, status, "no connector permits this destination")
	}
	// Agent clients send no Origin; a browser page that does is refused unless it is listed, so a web page
	// cannot reach the listener through a visitor's browser (DNS rebinding included).
	if o := r.Header.Get("Origin"); o != "" && !h.Cfg.Reverse.OriginAllowed(o) {
		refuse(http.StatusForbidden, "origin not allowed")
		return
	}
	if strings.HasPrefix(r.URL.Path, wellKnownPRM) {
		h.serveResourceMetadata(w, r, refuse)
		return
	}
	c, rest := h.Connectors.FindReverse(r.URL.Path, r.Method)
	if c == nil {
		refuse(http.StatusForbidden, "no connector for this path")
		return
	}
	up, ok := c.UpstreamPathFor(rest)
	if !ok {
		ev.Connector = c.Name
		refuse(http.StatusForbidden, "path is outside the connector's path_prefix")
		return
	}
	u := &url.URL{Scheme: c.UpstreamScheme, Host: c.Match.Host, Path: up, RawQuery: r.URL.RawQuery}
	if raw := r.URL.RawPath; raw != "" {
		u.RawPath = c.Reverse.UpstreamPath + strings.TrimPrefix(raw, c.Reverse.Path)
	}
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	rv := &reverseRequest{c: c, hadToken: r.Header.Get("Authorization") != "", publicPath: r.URL.Path, publicScheme: scheme, publicHost: r.Host}
	r.URL, r.Host, r.RequestURI = u, c.Match.Host, ""
	h.handle(w, r, rv)
}

var forwardingHeaders = []string{"Cookie", "Forwarded", "X-Forwarded-For", "X-Forwarded-Host", "X-Forwarded-Proto",
	"X-Forwarded-Port", "X-Real-Ip", "Origin"}

// shapeRequest drops what describes the client's side of the connection: the upstream should see the
// gateway, not a browser session or the address chain behind it.
func (rv *reverseRequest) shapeRequest(out *http.Request) {
	for _, k := range forwardingHeaders {
		out.Header.Del(k)
	}
}

// shapeResponse keeps the upstream's authentication challenge from reaching the client (an MCP client that
// sees an OAuth discovery hint would go and authenticate against the upstream itself) and points a redirect
// back at the gateway instead of the upstream.
func (rv *reverseRequest) shapeResponse(h http.Header, _ *http.Request) {
	h.Del("Www-Authenticate")
	if strings.HasPrefix(strings.ToLower(h.Get("Content-Type")), "text/event-stream") {
		h.Set("X-Accel-Buffering", "no") // a buffering proxy in front of the gateway would hold the events back
	}
	loc := h.Get("Location")
	if loc == "" {
		return
	}
	u, err := url.Parse(loc)
	if err != nil || !u.IsAbs() || !strings.EqualFold(u.Host, rv.c.Match.Host) {
		return
	}
	base := rv.c.Reverse.UpstreamPath
	if p := u.Path; p == base || strings.HasPrefix(p, base+"/") {
		u.Scheme, u.Host = rv.publicScheme, rv.publicHost
		u.Path = rv.c.Reverse.Path + strings.TrimPrefix(p, base)
		u.RawPath = ""
		h.Set("Location", u.String())
	}
}

// flushCopy copies a response body and flushes after every chunk, so server-sent events reach the client
// when they are produced.
func flushCopy(w http.ResponseWriter, body io.Reader, touch func()) {
	rc := http.NewResponseController(w)
	buf := make([]byte, 32<<10)
	for {
		n, err := body.Read(buf)
		if n > 0 {
			if touch != nil {
				touch()
			}
			if _, werr := w.Write(buf[:n]); werr != nil { //nolint:gosec // a forwarded response: the gateway relays bytes, it does not render them
				return
			}
			_ = rc.Flush()
		}
		if err != nil {
			return
		}
	}
}

// streams tracks the open reverse-proxy requests by caller, so revoking or disabling a caller ends them.
var streams = struct {
	mu sync.Mutex
	by map[string]map[*context.CancelCauseFunc]struct{}
}{by: map[string]map[*context.CancelCauseFunc]struct{}{}}

func trackStream(caller string, cancel context.CancelCauseFunc) (untrack func()) {
	k := &cancel
	streams.mu.Lock()
	if streams.by[caller] == nil {
		streams.by[caller] = map[*context.CancelCauseFunc]struct{}{}
	}
	streams.by[caller][k] = struct{}{}
	streams.mu.Unlock()
	return func() {
		streams.mu.Lock()
		delete(streams.by[caller], k)
		if len(streams.by[caller]) == 0 {
			delete(streams.by, caller)
		}
		streams.mu.Unlock()
	}
}

func closeStreams(caller string) int {
	streams.mu.Lock()
	list := make([]context.CancelCauseFunc, 0, len(streams.by[caller]))
	for k := range streams.by[caller] {
		list = append(list, *k)
	}
	streams.mu.Unlock()
	for _, cancel := range list {
		cancel(errRevoked)
	}
	return len(list)
}
