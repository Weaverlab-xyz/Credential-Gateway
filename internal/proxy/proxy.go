// Package proxy is an HTTP forward proxy that injects safe credentials into
// outbound requests according to connectors.
//
// Clients send plain-HTTP proxy requests (absolute-URI form). The connector
// decides the upstream scheme, so a client speaking http:// to the gateway
// reaches an https:// upstream with credentials injected and no TLS
// interception. CONNECT tunnels are refused (nothing to inject into).
package proxy

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Weaverlab-xyz/Credential-Gateway/internal/approval"
	"github.com/Weaverlab-xyz/Credential-Gateway/internal/audit"
	"github.com/Weaverlab-xyz/Credential-Gateway/internal/broker"
	"github.com/Weaverlab-xyz/Credential-Gateway/internal/config"
	"github.com/Weaverlab-xyz/Credential-Gateway/internal/connector"
	"github.com/Weaverlab-xyz/Credential-Gateway/internal/identity"
	"github.com/Weaverlab-xyz/Credential-Gateway/internal/limits"
	"github.com/Weaverlab-xyz/Credential-Gateway/internal/metrics"
	"github.com/Weaverlab-xyz/Credential-Gateway/internal/mitm"
	"github.com/Weaverlab-xyz/Credential-Gateway/internal/provider"
	"github.com/Weaverlab-xyz/Credential-Gateway/internal/reqid"
	"github.com/Weaverlab-xyz/Credential-Gateway/internal/tlsutil"
)

type Handler struct {
	Cfg        *config.Config
	Connectors *connector.Set
	Broker     *broker.Broker
	Audit      *audit.Logger
	CA         *mitm.CA // nil = CONNECT refused
	// Policies holds each connector's effective cache policy; a connector with none uses the Safe default.
	Policies map[string]broker.Policy
	// Transport is used for upstream calls; nil gives a verifying default.
	Transport http.RoundTripper
	// Identity decides which callers a request belongs to. nil = built from Cfg.
	Identity *identity.Matcher
	// Limits holds the limiter of each connector that has limits, keyed by connector name.
	Limits map[string]*limits.Limiter
	// Approvals holds pending requests and grants for connectors that need approval; nil = approval.Shared.
	Approvals *approval.Store
	// Approvers are the external approvers, by name, for connectors whose approval.approver names one.
	Approvers map[string]approval.Approver
	// TunnelMaxLife caps how long a CONNECT tunnel may stay open (0 = 5 minutes). A tunnel also ends
	// when its caller expires, its identity token expires, or the caller is disabled or revoked.
	TunnelMaxLife time.Duration

	once     sync.Once
	shared   *http.Transport // refuses internal upstream addresses
	internal *http.Transport // for connectors with allow_internal_upstream

	idOnce sync.Once
	id     *identity.Matcher
}

func actorOf(a identity.Actor) *audit.Actor {
	if a.Subject == "" && a.Issuer == "" && len(a.Via) == 0 && len(a.Claims) == 0 {
		return nil
	}
	return &audit.Actor{Subject: a.Subject, SpiffeID: a.SpiffeID, Issuer: a.Issuer, Via: a.Via, Claims: a.Claims}
}

func (h *Handler) matcher() *identity.Matcher {
	if h.Identity != nil {
		return h.Identity
	}
	h.idOnce.Do(func() { h.id = identity.NewMatcher(h.Cfg, nil) })
	return h.id
}

// callersOf is who this request belongs to. Inside a CONNECT tunnel that is who the tunnel was
// opened as: clients send their proxy credentials on the CONNECT, not again inside it.
func (h *Handler) callersOf(r *http.Request) []identity.Result {
	if matched, ok := identity.Remembered(r.Context()); ok {
		return matched
	}
	return h.matcher().Identify(r, "", identity.Proxy)
}

var hopHeaders = []string{"Connection", "Proxy-Connection", "Keep-Alive", "Proxy-Authenticate",
	"Proxy-Authorization", "Te", "Trailer", "Transfer-Encoding", "Upgrade"}

func (h *Handler) transport(allowInternal bool) http.RoundTripper {
	if h.Transport != nil {
		return h.Transport
	}
	// Shared transports so upstream connections are pooled and reused. They are separate because a
	// pooled connection must never carry a request whose connector has a stricter address policy.
	h.once.Do(func() {
		mk := func(allow bool) *http.Transport {
			return &http.Transport{
				DialContext:           dialer(allow).DialContext,
				TLSClientConfig:       tlsutil.Apply(&tls.Config{MinVersion: tls.VersionTLS12}),
				Proxy:                 nil, // never chain through env proxies (would loop / leak creds)
				TLSHandshakeTimeout:   10 * time.Second,
				ResponseHeaderTimeout: 60 * time.Second,
				IdleConnTimeout:       90 * time.Second,
				MaxIdleConnsPerHost:   16,
			}
		}
		h.shared, h.internal = mk(false), mk(true)
	})
	if allowInternal {
		return h.internal
	}
	return h.shared
}

func deny(w http.ResponseWriter, status int, msg string) { http.Error(w, msg, status) }

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodConnect {
		h.connect(w, r)
		return
	}
	if !r.URL.IsAbs() || r.URL.Host == "" {
		deny(w, http.StatusBadRequest, "this is a forward proxy: use absolute-URI requests")
		return
	}
	h.forward(w, r)
}

// forward applies connector, caller and injection rules to an absolute-URI
// request (from a plain proxy request or decrypted inside a CONNECT tunnel).
func (h *Handler) forward(w http.ResponseWriter, r *http.Request) { h.handle(w, r, nil) }

// handle is the core both entry points share. rv is nil for a forward-proxy request; for a reverse-proxy
// request it carries the connector the client's path selected, and r already names the upstream.
func (h *Handler) handle(w http.ResponseWriter, r *http.Request, rv *reverseRequest) {
	start := time.Now()
	rid := reqid.ID(r)
	traceparent, traceID := reqid.Trace(r.Header.Get("Traceparent"))
	w.Header().Set(reqid.Header, rid)
	ev := audit.Event{Kind: "proxy", RequestID: rid, TraceID: traceID, Ref: map[string]string{"host": r.URL.Host, "path": r.URL.Path, "method": r.Method}, Asserted: identity.Asserted(r, h.Cfg.AuditHeaders)}
	endpoint := "proxy"
	if rv != nil {
		endpoint = "reverse"
		ev.Ref["mode"] = "reverse"
		ev.Ref["path"] = rv.publicPath // what the client asked for, not the rewritten upstream path
	}
	metrics.Default.AddGauge("ccgateway_inflight_requests", 1, "endpoint", endpoint)
	defer func() {
		metrics.Default.AddGauge("ccgateway_inflight_requests", -1, "endpoint", endpoint)
		metrics.Default.Observe("ccgateway_request_duration_seconds", time.Since(start).Seconds(), "endpoint", endpoint, "connector", ev.Connector)
	}()

	if connector.HasDotSegment(r.URL.Path) {
		ev.Outcome, ev.Detail = "denied", "path has dot segments"
		h.Audit.Log(ev)
		deny(w, http.StatusBadRequest, "the request path must not contain . or .. segments")
		return
	}
	var c *connector.Connector
	var matchedHere []identity.Result
	if rv != nil {
		c = rv.c
		matchedHere = h.matcher().Identify(r, "", identity.CCP) // the client's own token or certificate, as at the CCP endpoint
	} else {
		c = h.Connectors.Find(r.URL.Host, r.Method, r.URL)
		matchedHere = h.callersOf(r)
	}
	if c == nil {
		ev.Outcome, ev.Detail = "denied", "no connector for host"
		h.Audit.Log(ev)
		deny(w, http.StatusForbidden, "no connector permits this destination")
		return
	}
	ev.Connector, ev.Provider = c.Name, c.Provider
	picked, ok := identity.Pick(matchedHere, c.Callers)
	noDevice := !ok && rv != nil && h.matcher().LacksOnlySpiffeID(r, c.Callers, identity.CCP)
	if !ok && !noDevice && rv != nil && rv.c.Reverse.OAuth && h.Cfg.Reverse.OAuth != nil && len(matchedHere) == 0 {
		// Nobody was identified (no token, or one that did not verify): tell an MCP client where to sign in,
		// when there is an address to advertise (a host that is not in public_hosts gets the plain refusal).
		if base, advertise := h.Cfg.Reverse.OAuth.BaseFor(rv.publicHost); advertise {
			ev.Outcome, ev.Detail = "denied", "oauth challenge: no valid token"
			h.Audit.Log(ev)
			why := "no_token"
			if rv.hadToken {
				why = "invalid_token"
			}
			metrics.Default.Inc("ccgateway_oauth_challenges_total", "connector", c.Name, "reason", why)
			rv.challenge(w, base)
			return
		}
	}
	if !ok {
		ev.Outcome, ev.Detail = "denied", "caller not permitted"
		if n, why, blocked := identity.Blocked(matchedHere, c.Callers); blocked {
			ev.Detail = "caller " + n + " is " + why // for the audit log only: the client gets the same 403
		} else if noDevice {
			ev.Detail = "the token is good but the device did not prove its SPIFFE ID"
		}
		h.Audit.Log(ev)
		deny(w, http.StatusForbidden, "no connector permits this destination")
		return
	}
	caller := picked.Name
	ev.Caller, ev.Actor = caller, actorOf(picked.Actor)
	if rv != nil {
		// A stream is identified once and then runs for minutes: bound it, and let a revoke end it.
		life := h.Cfg.Reverse.StreamLife()
		if !picked.Until.IsZero() && time.Until(picked.Until) < life {
			life = time.Until(picked.Until)
		}
		ctx, cancel := context.WithCancelCause(r.Context())
		lifeT := time.AfterFunc(life, func() { cancel(errMaxLife) })
		defer lifeT.Stop()
		if idle := h.Cfg.Reverse.IdleTimeout(); idle > 0 {
			idleT := time.AfterFunc(idle, func() { cancel(errIdle) })
			defer idleT.Stop()
			rv.touch = func() { idleT.Reset(idle) }
		}
		defer cancel(nil)
		defer trackStream(caller, cancel)()
		r = r.WithContext(ctx)
		metrics.Default.AddGauge("ccgateway_reverse_streams_active", 1, "connector", c.Name)
		defer func() { // runs first: the reason is read before the context is cancelled
			metrics.Default.AddGauge("ccgateway_reverse_streams_active", -1, "connector", c.Name)
			metrics.Default.Inc("ccgateway_reverse_streams_ended_total", "connector", c.Name, "reason", endReason(ctx))
		}()
	}

	// Limits come after the caller is authorized (so a stranger cannot spend or probe them) and
	// before the credential is fetched (so a refused request costs the Safe nothing).
	if lim := h.Limits[c.Name]; lim != nil {
		release, d := lim.Acquire(caller, picked.Actor.Subject)
		if !d.OK {
			ev.Outcome, ev.Detail = "limited", "limit: "+d.Reason
			h.Audit.Log(ev)
			metrics.Default.Inc("ccgateway_limited_total", "endpoint", "proxy", "connector", c.Name, "reason", d.Reason)
			w.Header().Set("Retry-After", strconv.Itoa(int(d.RetryAfter/time.Second)))
			deny(w, http.StatusTooManyRequests, "too many requests for this destination; retry after the time in Retry-After")
			return
		}
		defer release()
	}
	if max := c.Limits.MaxRequestBytes; max > 0 {
		if r.ContentLength > max {
			ev.Outcome, ev.Detail = "limited", "limit: request body too large"
			h.Audit.Log(ev)
			metrics.Default.Inc("ccgateway_limited_total", "endpoint", "proxy", "connector", c.Name, "reason", "body_size")
			deny(w, http.StatusRequestEntityTooLarge, "request body is larger than this destination allows")
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, max) // also stops a body that lies about its length
	}

	if c.Approval.Required {
		ttl, _ := c.Approval.TTL()
		dec := approval.Resolve(r.Context(), h.Approvals, h.Approvers, c.Approval.Approver, approval.Info{Caller: caller, Subject: picked.Actor.Subject,
			Target: "connector:" + c.Name, Reason: ev.Asserted["Reason"], Policy: approval.Policy{GrantTTL: ttl, Uses: c.Approval.Uses}})
		switch {
		case dec.Unavailable:
			// Fail closed: a request that could not be checked is refused, never allowed.
			ev.Outcome, ev.Detail = "error", "approver unavailable: "+dec.Detail
			h.Audit.Log(ev)
			w.Header().Set("Retry-After", "30")
			deny(w, http.StatusServiceUnavailable, "the approval system could not be reached, so this request was refused; retry shortly")
			return
		case dec.Denied:
			ev.Outcome, ev.Detail = "denied", "approval rejected: "+dec.PendingID
			h.Audit.Log(ev)
			w.Header().Set("X-Approval-Request", dec.PendingID)
			deny(w, http.StatusForbidden, "the approval request "+dec.PendingID+" was rejected")
			return
		}
		if !dec.Allowed {
			ev.Outcome, ev.Detail = "approval_required", "request "+dec.PendingID
			if dec.Full {
				ev.Detail = "too many requests are waiting for approval"
			}
			h.Audit.Log(ev)
			w.Header().Set("Retry-After", "30")
			w.Header().Set("X-Approval-Request", dec.PendingID)
			deny(w, http.StatusForbidden, "a person must approve this request first (request "+dec.PendingID+"); retry once it is approved")
			return
		}
		ev.Ref["approved_by"], ev.Ref["grant"] = dec.Approver, dec.GrantID
	}

	readCtx, served := broker.WithServed(r.Context())
	fields, err := h.read(readCtx, c)
	if err != nil {
		if d, throttled := provider.RetryAfterOf(err); throttled {
			// The Safe (or the configured budget) says wait: 503 + Retry-After lets the client back off.
			ev.Outcome, ev.Detail = "throttled", "credential fetch: rate limited"
			h.Audit.Log(ev)
			w.Header().Set("Retry-After", strconv.Itoa(int((d+time.Second-1)/time.Second)))
			deny(w, http.StatusServiceUnavailable, "the safe is rate limiting this gateway; retry after the time in Retry-After")
			return
		}
		ev.Outcome, ev.Detail = "error", "credential fetch: "+kind(err)
		h.Audit.Log(ev)
		deny(w, http.StatusBadGateway, "credential unavailable")
		return
	}

	// With refresh_on_401 the body is held (up to a cap) so the request can be sent again once.
	var held []byte
	replayable := r.Body == nil || r.Body == http.NoBody
	if c.RefreshOn401 && !replayable {
		b, err := io.ReadAll(io.LimitReader(r.Body, maxReplayBody+1))
		if err != nil {
			ev.Outcome, ev.Detail = "error", "request body unreadable"
			h.Audit.Log(ev)
			deny(w, http.StatusBadRequest, "the request body could not be read")
			return
		}
		if int64(len(b)) <= maxReplayBody {
			held, replayable = b, true
			r.Body = io.NopCloser(bytes.NewReader(b))
		} else {
			r.Body = struct {
				io.Reader
				io.Closer
			}{io.MultiReader(bytes.NewReader(b), r.Body), r.Body}
		}
	}
	build := func(f map[string]string) (*http.Request, error) {
		out := r.Clone(r.Context())
		out.RequestURI = ""
		out.URL = &url.URL{Scheme: c.UpstreamScheme, Host: r.URL.Host, Path: r.URL.Path, RawPath: r.URL.RawPath, RawQuery: r.URL.RawQuery}
		out.Host = r.URL.Host
		if held != nil {
			out.Body = io.NopCloser(bytes.NewReader(held))
		}
		for _, hh := range hopHeaders {
			out.Header.Del(hh)
		}
		if rv != nil {
			rv.shapeRequest(out)
		}
		out.Header.Set(reqid.Header, rid) // the destination's logs can be matched to ours
		out.Header.Set("Traceparent", traceparent)
		if c.ScrubResponseBody {
			out.Header.Del("Accept-Encoding") // let the transport ask for gzip itself and decode it, so the body can be scanned
		}
		c.ShapeRequest(out) // header rules first: nothing configured there can override the credential
		if err := c.Apply(out, f); err != nil {
			return nil, err
		}
		return out, nil
	}
	out, err := build(fields)
	if err != nil {
		ev.Outcome, ev.Detail = "error", "inject: "+err.Error() // error names a field, never a value
		h.Audit.Log(ev)
		deny(w, http.StatusBadGateway, "credential injection failed")
		return
	}
	secrets := connector.Secrets(fields) // to remove an echo of the credential from the response
	firstSum := fieldsSum(fields)
	for k := range fields {
		fields[k] = ""
	}

	resp, err := h.transport(c.AllowInternalUpstream).RoundTrip(out)
	if err != nil {
		ev.Outcome, ev.Detail = "error", "upstream request failed"
		if errors.Is(err, context.Canceled) {
			ev.Detail = "client went away"
		}
		if errors.Is(err, errInternalUpstream) {
			ev.Detail = "upstream address is internal; set allow_internal_upstream on the connector if that is intended"
		}
		h.Audit.Log(ev)
		deny(w, http.StatusBadGateway, "upstream unreachable")
		return
	}
	refreshed := ""
	if c.RefreshOn401 && resp.StatusCode == http.StatusUnauthorized && replayable && refreshAllowed(c.Name) {
		// The Safe's value may have been rotated since it was cached: fetch it fresh, and send the request
		// again once only if the value really is different.
		h.Broker.Revoke(c.Provider, provider.Ref(c.Ref))
		nf, rerr := h.read(readCtx, c)
		switch {
		case rerr != nil:
			refreshed = "credential refresh after 401 failed: " + kind(rerr)
			metrics.Default.Inc("ccgateway_credential_refresh_total", "connector", c.Name, "result", "error")
		case fieldsSum(nf) == firstSum:
			refreshed = "credential re-read after 401: unchanged"
			metrics.Default.Inc("ccgateway_credential_refresh_total", "connector", c.Name, "result", "unchanged")
		default:
			out2, berr := build(nf)
			if berr != nil {
				refreshed = "credential refresh after 401 failed: inject"
				metrics.Default.Inc("ccgateway_credential_refresh_total", "connector", c.Name, "result", "error")
				break
			}
			secrets = append(secrets, connector.Secrets(nf)...)
			for k := range nf {
				nf[k] = ""
			}
			resp2, terr := h.transport(c.AllowInternalUpstream).RoundTrip(out2)
			if terr != nil {
				refreshed = "credential refreshed after 401, but the retry failed"
				metrics.Default.Inc("ccgateway_credential_refresh_total", "connector", c.Name, "result", "error")
				break
			}
			resp.Body.Close()
			resp = resp2
			refreshed = "credential refreshed after 401"
			metrics.Default.Inc("ccgateway_credential_refresh_total", "connector", c.Name, "result", "retried")
		}
	}
	defer resp.Body.Close()
	for _, hh := range hopHeaders {
		resp.Header.Del(hh)
	}
	if rv != nil {
		rv.shapeResponse(resp.Header, r)
	}
	metrics.Default.Inc("ccgateway_upstream_responses_total", "connector", c.Name, "class", strconv.Itoa(resp.StatusCode/100)+"xx")
	echoed := c.ShapeResponse(resp.Header, secrets)
	var body []byte
	scrubbed := 0
	if c.ScrubResponseBody {
		limit := c.ScrubMaxBytes
		if limit <= 0 {
			limit = connector.DefaultScrubMax
		}
		b, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
		if err != nil || int64(len(b)) > limit {
			// Never pass on a body that could not be scanned in full.
			ev.Outcome, ev.Detail = "error", "response body too large or unreadable to scrub"
			h.Audit.Log(ev)
			deny(w, http.StatusBadGateway, "the destination's response could not be scanned for credentials")
			return
		}
		body, scrubbed = connector.ScrubBody(b, secrets)
		resp.Header.Del("Content-Length")
		resp.Header.Del("Content-Md5")
		resp.Header.Del("Etag") // describes the unmodified body
	}
	for k, vs := range resp.Header {
		for _, v := range vs {
			w.Header().Add(k, v)
		}
	}
	if c.ScrubResponseBody {
		w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	}
	w.WriteHeader(resp.StatusCode) // redirects are passed through, never followed
	if c.ScrubResponseBody {
		_, _ = w.Write(body) //nolint:gosec // a forwarded response with the credential removed: the gateway relays bytes, it does not render them
	} else {
		if rv != nil {
			flushCopy(w, resp.Body, rv.touch) // a stream must reach the client as it is produced
		} else {
			_, _ = io.Copy(w, resp.Body)
		}
	}
	ev.Outcome, ev.Detail = "ok", strings.TrimSpace(resp.Status)
	if refreshed != "" {
		ev.Detail += "; " + refreshed
	}
	if rv != nil {
		if why := reasonText[endReason(r.Context())]; why != "" {
			ev.Detail += "; the request was ended: " + why
		}
	}
	if served.Stale {
		ev.Detail += "; served from the cache past its ttl: the Safe was unavailable"
	}
	if echoed {
		ev.Detail += "; a response header carried the credential and was removed"
	}
	if scrubbed > 0 {
		ev.Detail += fmt.Sprintf("; the credential appeared %d time(s) in the response body and was removed", scrubbed)
	}
	h.Audit.Log(ev)
}

func kind(err error) string {
	switch {
	case errors.Is(err, provider.ErrApprovalPending):
		return "waiting for approval in the Safe"
	case errors.Is(err, provider.ErrNotFound):
		return "not found"
	case errors.Is(err, provider.ErrForbidden):
		return "forbidden"
	case errors.Is(err, provider.ErrUnauthorized):
		return "gateway auth failed"
	}
	return "error"
}

// ---------- CONNECT interception ----------

func (h *Handler) connect(w http.ResponseWriter, r *http.Request) {
	hostport := r.Host
	rid := reqid.ID(r)
	w.Header().Set(reqid.Header, rid)
	ev := audit.Event{Kind: "proxy", RequestID: rid, Ref: map[string]string{"host": hostport, "method": "CONNECT"}, Asserted: identity.Asserted(r, h.Cfg.AuditHeaders)}
	if h.CA == nil {
		ev.Outcome, ev.Detail = "denied", "CONNECT without proxy.mitm"
		h.Audit.Log(ev)
		deny(w, http.StatusNotImplemented, "CONNECT is not enabled on this gateway; send http:// requests instead")
		return
	}
	host, port, err := net.SplitHostPort(hostport)
	if err != nil {
		host, port = hostport, "443"
	}
	host = strings.ToLower(host)
	key := host // connectors match "host", or "host:port" for non-default ports
	if port != "443" {
		key = net.JoinHostPort(host, port)
	}

	// Only tunnel to a host that has a connector this caller may use. Unknown
	// host and unauthorized caller get the same answer.
	caller, ok := "", false
	var actor identity.Actor
	var until time.Time
	matched := h.callersOf(r)
	for _, c := range h.Connectors.All() {
		if c.Match.Host != key {
			continue
		}
		if who, allowed := identity.Pick(matched, c.Callers); allowed {
			caller, actor, ok, until = who.Name, who.Actor, true, who.Until
			break
		}
	}
	if !ok {
		ev.Outcome, ev.Detail = "denied", "no connector for host or caller not permitted"
		for _, c := range h.Connectors.All() {
			if c.Match.Host != key {
				continue
			}
			if n, why, blocked := identity.Blocked(matched, c.Callers); blocked {
				ev.Detail = "caller " + n + " is " + why
				break
			}
		}
		h.Audit.Log(ev)
		deny(w, http.StatusForbidden, "no connector permits this destination")
		return
	}
	ev.Caller, ev.Actor = caller, actorOf(actor)

	hj, canHijack := w.(http.Hijacker)
	if !canHijack {
		deny(w, http.StatusInternalServerError, "connection cannot be taken over")
		return
	}
	conn, _, err := hj.Hijack()
	if err != nil {
		return
	}
	conn.SetDeadline(time.Now().Add(15 * time.Second))
	if _, err := conn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n")); err != nil {
		conn.Close()
		return
	}
	tc := tls.Server(conn, h.CA.TLSConfig(host))
	if err := tc.Handshake(); err != nil {
		ev.Outcome, ev.Detail = "error", "tunnel TLS handshake failed (does the client trust the gateway CA?)"
		h.Audit.Log(ev)
		conn.Close()
		return
	}
	conn.SetDeadline(time.Time{})
	ev.Outcome, ev.Detail = "ok", "tunnel established"
	h.Audit.Log(ev)

	// The caller was identified once, now. Bound the tunnel so that decision cannot outlive its grounds:
	// the tunnel ends at the earliest of a fixed maximum, the caller's expiry and the token's expiry, and at
	// once if the caller is disabled or revoked (CloseTunnels).
	life := h.TunnelMaxLife
	if life <= 0 {
		life = defaultTunnelMaxLife
	}
	end := time.Now().Add(life)
	if !until.IsZero() && until.Before(end) {
		end = until
	}
	untrack := trackTunnel(caller, tc)
	defer untrack()
	timer := time.AfterFunc(time.Until(end), func() { _ = tc.Close() })
	defer timer.Stop()

	inner := &http.Server{
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       60 * time.Second,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, ir *http.Request) {
			// The tunnel's host is authoritative: ignore whatever Host the client sends.
			ir.URL.Scheme, ir.URL.Host, ir.Host = "https", key, key
			h.forward(w, ir.WithContext(identity.WithMatched(ir.Context(), matched)))
		}),
	}
	inner.Serve(newOneShot(tc)) // returns once the client closes the tunnel
}

// oneShot is a listener that yields a single, already-established connection
// and reports closed once that connection is closed.
type oneShot struct {
	ch   chan net.Conn
	done chan struct{}
	addr net.Addr
}

type notifyConn struct {
	net.Conn
	once sync.Once
	done chan struct{}
}

func (c *notifyConn) Close() error {
	c.once.Do(func() { close(c.done) })
	return c.Conn.Close()
}

func newOneShot(c net.Conn) *oneShot {
	l := &oneShot{ch: make(chan net.Conn, 1), done: make(chan struct{}), addr: c.LocalAddr()}
	l.ch <- &notifyConn{Conn: c, done: l.done}
	return l
}

func (l *oneShot) Accept() (net.Conn, error) {
	select {
	case c := <-l.ch:
		return c, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}
func (l *oneShot) Close() error   { return nil }
func (l *oneShot) Addr() net.Addr { return l.addr }

// read fetches the connector's secret under its effective cache policy.
func (h *Handler) read(ctx context.Context, c *connector.Connector) (map[string]string, error) {
	if pol, ok := h.Policies[c.Name]; ok {
		return h.Broker.GetWith(ctx, c.Provider, provider.Ref(c.Ref), pol)
	}
	return h.Broker.Get(ctx, c.Provider, provider.Ref(c.Ref))
}

// maxReplayBody is the largest request body held so it can be sent again after a credential refresh.
const maxReplayBody = 64 << 10

var (
	refreshMu   sync.Mutex
	refreshLast = map[string]time.Time{}
)

// refreshAllowed lets a connector force a credential refresh once per 30 seconds, so a token that is
// simply revoked does not send every request to the Safe.
func refreshAllowed(name string) bool {
	refreshMu.Lock()
	defer refreshMu.Unlock()
	if t, ok := refreshLast[name]; ok && time.Since(t) < 30*time.Second {
		return false
	}
	refreshLast[name] = time.Now()
	return true
}

// fieldsSum identifies a credential value without keeping it.
func fieldsSum(f map[string]string) [32]byte {
	keys := make([]string, 0, len(f))
	for k := range f {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	h := sha256.New()
	for _, k := range keys {
		_, _ = io.WriteString(h, k+"\x00"+f[k]+"\x00")
	}
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}
