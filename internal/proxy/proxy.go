// Package proxy is an HTTP forward proxy that injects vault credentials into
// outbound requests according to connectors.
//
// Clients send plain-HTTP proxy requests (absolute-URI form). The connector
// decides the upstream scheme, so a client speaking http:// to the gateway
// reaches an https:// upstream with credentials injected and no TLS
// interception. CONNECT tunnels are refused (nothing to inject into).
package proxy

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/beyondtrust-se/ccgateway/internal/audit"
	"github.com/beyondtrust-se/ccgateway/internal/broker"
	"github.com/beyondtrust-se/ccgateway/internal/config"
	"github.com/beyondtrust-se/ccgateway/internal/connector"
	"github.com/beyondtrust-se/ccgateway/internal/identity"
	"github.com/beyondtrust-se/ccgateway/internal/provider"
)

type Handler struct {
	Cfg        *config.Config
	Connectors *connector.Set
	Broker     *broker.Broker
	Audit      *audit.Logger
	// Transport is used for upstream calls; nil gives a verifying default.
	Transport http.RoundTripper
}

var hopHeaders = []string{"Connection", "Proxy-Connection", "Keep-Alive", "Proxy-Authenticate",
	"Proxy-Authorization", "Te", "Trailer", "Transfer-Encoding", "Upgrade"}

func (h *Handler) transport() http.RoundTripper {
	if h.Transport != nil {
		return h.Transport
	}
	return &http.Transport{
		TLSClientConfig:     &tls.Config{MinVersion: tls.VersionTLS12},
		Proxy:               nil, // never chain through env proxies (would loop / leak creds)
		TLSHandshakeTimeout: 10 * time.Second,
	}
}

func deny(w http.ResponseWriter, status int, msg string) { http.Error(w, msg, status) }

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodConnect {
		deny(w, http.StatusNotImplemented, "CONNECT not supported: send http:// requests; the gateway upgrades to HTTPS per connector")
		return
	}
	if !r.URL.IsAbs() || r.URL.Host == "" {
		deny(w, http.StatusBadRequest, "this is a forward proxy: use absolute-URI requests")
		return
	}
	ev := audit.Event{Kind: "proxy", Ref: map[string]string{"host": r.URL.Host, "path": r.URL.Path, "method": r.Method}}

	c := h.Connectors.Find(r.URL.Host, r.URL)
	if c == nil {
		ev.Outcome, ev.Detail = "denied", "no connector for host"
		h.Audit.Log(ev)
		deny(w, http.StatusForbidden, "no connector permits this destination")
		return
	}
	ev.Connector, ev.Provider = c.Name, c.Provider
	caller, ok := identity.Allowed(identity.Match(h.Cfg.Callers, r, ""), c.Callers)
	if !ok {
		ev.Outcome, ev.Detail = "denied", "caller not permitted"
		h.Audit.Log(ev)
		deny(w, http.StatusForbidden, "no connector permits this destination")
		return
	}
	ev.Caller = caller

	fields, err := h.Broker.Get(r.Context(), c.Provider, provider.Ref(c.Ref))
	if err != nil {
		ev.Outcome, ev.Detail = "error", "credential fetch: "+kind(err)
		h.Audit.Log(ev)
		deny(w, http.StatusBadGateway, "credential unavailable")
		return
	}

	out := r.Clone(r.Context())
	out.RequestURI = ""
	out.URL = &url.URL{Scheme: c.UpstreamScheme, Host: r.URL.Host, Path: r.URL.Path, RawPath: r.URL.RawPath, RawQuery: r.URL.RawQuery}
	out.Host = r.URL.Host
	for _, hh := range hopHeaders {
		out.Header.Del(hh)
	}
	if err := c.Apply(out, fields); err != nil {
		ev.Outcome, ev.Detail = "error", "inject: "+err.Error() // error names a field, never a value
		h.Audit.Log(ev)
		deny(w, http.StatusBadGateway, "credential injection failed")
		return
	}
	for k := range fields {
		fields[k] = ""
	}

	resp, err := h.transport().RoundTrip(out)
	if err != nil {
		ev.Outcome, ev.Detail = "error", "upstream request failed"
		if errors.Is(err, context.Canceled) {
			ev.Detail = "client went away"
		}
		h.Audit.Log(ev)
		deny(w, http.StatusBadGateway, "upstream unreachable")
		return
	}
	defer resp.Body.Close()
	for _, hh := range hopHeaders {
		resp.Header.Del(hh)
	}
	for k, vs := range resp.Header {
		for _, v := range vs {
			w.Header().Add(k, v)
		}
	}
	w.WriteHeader(resp.StatusCode) // redirects are passed through, never followed
	io.Copy(w, resp.Body)
	ev.Outcome, ev.Detail = "ok", strings.TrimSpace(resp.Status)
	h.Audit.Log(ev)
}

func kind(err error) string {
	switch {
	case errors.Is(err, provider.ErrNotFound):
		return "not found"
	case errors.Is(err, provider.ErrForbidden):
		return "forbidden"
	case errors.Is(err, provider.ErrUnauthorized):
		return "gateway auth failed"
	}
	return "error"
}
