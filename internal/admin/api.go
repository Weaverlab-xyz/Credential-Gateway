package admin

import (
	"context"
	"net/http"
	"strings"
	"sync"

	"github.com/Weaverlab-xyz/Credential-Gateway/internal/config"
	"github.com/Weaverlab-xyz/Credential-Gateway/internal/identity"
)

// need is the permission a management endpoint requires.
type need int

const (
	needRead need = iota + 1
	needWrite
	needApprove
)

func (n need) String() string {
	switch n {
	case needRead:
		return "read"
	case needWrite:
		return "write"
	case needApprove:
		return "approve"
	}
	return ""
}

// RouteInfo describes one management endpoint: its method and path pattern and the permission
// ("read", "write" or "approve") it needs. The OpenAPI document is checked against this list.
type RouteInfo struct {
	Pattern string
	Scope   string
}

type principalKey struct{}

// principal is who made an API request with an OAuth access token.
type principal struct{ who string }

func withPrincipal(ctx context.Context, p principal) context.Context {
	return context.WithValue(ctx, principalKey{}, p)
}

func principalOf(r *http.Request) (principal, bool) {
	p, ok := r.Context().Value(principalKey{}).(principal)
	return p, ok
}

// APIRoutes lists the management endpoints, after Routes has been called.
func (s *Server) APIRoutes() []RouteInfo { return s.routes }

// api registers a management endpoint. It accepts either a console session (the signed-in
// administrator, who may do everything the console can) or an OAuth access token whose scopes
// allow the operation.
func (s *Server) api(mux *http.ServeMux, pattern string, n need, h http.HandlerFunc) {
	s.routes = append(s.routes, RouteInfo{Pattern: pattern, Scope: n.String()})
	mux.HandleFunc(pattern, s.authorize(n, h))
}

// roleOf names what the request's console session may do ("access token" for an API caller).
func (s *Server) roleOf(r *http.Request) string {
	if _, ok := principalOf(r); ok {
		return "access token"
	}
	sess, ok := s.sessionOf(r)
	if !ok {
		return ""
	}
	return roleName(sess.perms)
}

// can reports whether the request may do n: by its console session, or always for an access token that
// got this far, because the API checked its scopes before the handler ran.
func (s *Server) can(r *http.Request, n need) bool {
	if _, ok := principalOf(r); ok {
		return true
	}
	sess, ok := s.sessionOf(r)
	return ok && sess.perms.has(n)
}

func bearerToken(r *http.Request) string {
	h := r.Header.Get("Authorization")
	if len(h) > 7 && strings.EqualFold(h[:7], "Bearer ") {
		return strings.TrimSpace(h[7:])
	}
	return ""
}

// verifier returns the access-token verifier for the current configuration, or nil when
// admin.api is not configured. It is rebuilt when the configuration changes.
func (s *Server) verifier() (*identity.TokenVerifier, config.AdminAPIConfig) {
	cfg := s.App.State().Cfg.Admin.API
	if !cfg.Enabled() {
		return nil, cfg
	}
	s.vmu.Lock()
	defer s.vmu.Unlock()
	if s.ver == nil || s.verCfg != cfg {
		s.ver, s.verCfg = identity.NewTokenVerifier(cfg.JWT(), nil), cfg
	}
	return s.ver, cfg
}

type verifierState struct {
	vmu    sync.Mutex
	ver    *identity.TokenVerifier
	verCfg config.AdminAPIConfig
}

func (s *Server) authorize(n need, h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if raw := bearerToken(r); raw != "" {
			s.serveBearer(n, raw, h, w, r)
			return
		}
		if !s.valid(r) {
			w.Header().Set("WWW-Authenticate", `Bearer realm="ccgateway"`)
			jerr(w, 401, "not signed in")
			return
		}
		sess, _ := s.sessionOf(r)
		if !sess.perms.has(n) {
			jerr(w, 403, "your console role ("+roleName(sess.perms)+") does not allow this")
			return
		}
		// A console session carries a cookie the browser sends on its own, so a change also needs
		// the custom header that a cross-site page cannot add.
		if r.Method != http.MethodGet && r.Header.Get("X-Requested-With") != "ccgw" {
			jerr(w, 400, "missing header")
			return
		}
		h(w, r)
	}
}

func (s *Server) serveBearer(n need, raw string, h http.HandlerFunc, w http.ResponseWriter, r *http.Request) {
	ver, cfg := s.verifier()
	if ver == nil {
		w.Header().Set("WWW-Authenticate", `Bearer realm="ccgateway", error="invalid_token"`)
		jerr(w, 401, "access tokens are not accepted: admin.api is not configured on this gateway")
		return
	}
	tok, ok := ver.Verify(raw)
	if !ok {
		w.Header().Set("WWW-Authenticate", `Bearer realm="ccgateway", error="invalid_token"`)
		jerr(w, 401, "the access token is invalid, expired, or not for this API")
		return
	}
	rd, wr, ap := cfg.Scopes()
	have := tok.Scopes()
	var needed string
	var allowed bool
	switch n {
	case needRead:
		needed, allowed = rd, have[rd] || have[wr]
	case needWrite:
		needed, allowed = wr, have[wr]
	case needApprove:
		needed, allowed = ap, have[ap]
	}
	if !allowed {
		w.Header().Set("WWW-Authenticate", `Bearer realm="ccgateway", error="insufficient_scope", scope="`+needed+`"`)
		jerr(w, 403, "the access token lacks the scope "+needed)
		return
	}
	who := "oauth:" + identity.Clean(tok.Subject, 128)
	if c := tok.Client(); c != "" && c != tok.Subject {
		who += " (client " + c + ")"
	}
	h(w, r.WithContext(withPrincipal(r.Context(), principal{who: who})))
}
