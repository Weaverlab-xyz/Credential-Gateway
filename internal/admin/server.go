// Package admin is the embedded web console. It edits the gateway's
// non-secret configuration and never stores or accepts secret values: safe
// credentials are references (environment variable or file).
package admin

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io/fs"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/Weaverlab-xyz/Credential-Gateway/integrations"
	"github.com/Weaverlab-xyz/Credential-Gateway/internal/app"
	"github.com/Weaverlab-xyz/Credential-Gateway/internal/audit"
	"github.com/Weaverlab-xyz/Credential-Gateway/internal/broker"
	"github.com/Weaverlab-xyz/Credential-Gateway/internal/config"
	"github.com/Weaverlab-xyz/Credential-Gateway/internal/connector"
	"github.com/Weaverlab-xyz/Credential-Gateway/internal/identity"
	"github.com/Weaverlab-xyz/Credential-Gateway/internal/provider"
	"github.com/Weaverlab-xyz/Credential-Gateway/internal/rolestore"
	"github.com/Weaverlab-xyz/Credential-Gateway/internal/version"
)

//go:embed static
var staticFS embed.FS

type session struct {
	exp   time.Time
	who   string
	perms perm
	ids   []string // how the person is known to an access manager (subject, email), to end their sessions on revoke
}

type Server struct {
	App  *app.App
	oidc *oidcAuth

	mu       sync.Mutex // serializes config writes
	sessMu   sync.Mutex
	sessions map[string]session
	fails    map[string][]time.Time

	routes []RouteInfo // the management endpoints, for the OpenAPI document and its tests
	verifierState
	roleState
	oauthMu sync.Mutex
	oauthEP *oauthEndpoints
}

var nameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)

func (s *Server) Routes() http.Handler {
	s.sessions = map[string]session{}
	s.fails = map[string][]time.Time{}
	if cfg := s.App.State().Cfg.Admin; cfg.OIDC.Issuer != "" {
		s.oidc = newOIDC(cfg.OIDC, !cfg.Insecure)
	}
	mux := http.NewServeMux()
	sub, _ := fs.Sub(staticFS, "static")
	mux.Handle("/", http.FileServer(http.FS(sub)))
	mux.HandleFunc("GET /api/login-options", s.loginOptions)
	mux.HandleFunc("GET /api/theme", s.theme)
	for _, w := range s.App.State().Cfg.Admin.Theme.Resolve().Warnings {
		log.Printf("WARNING: admin.theme: %s", w)
	}
	mux.HandleFunc("GET /auth/login", s.oidcLogin)
	mux.HandleFunc("GET /auth/callback", s.oidcCallback)
	mux.HandleFunc("POST /api/login", s.login)
	mux.HandleFunc("POST /api/logout", s.auth(s.logout))
	s.registerEntitle(mux)
	s.routes = nil
	// The management API: every endpoint takes a console session or an OAuth access token with the
	// scope shown. The OpenAPI document at /api/openapi.json describes them and is checked against
	// this list by a test.
	s.api(mux, "GET /api/state", needRead, s.state)
	s.api(mux, "GET /api/integrations", needRead, s.integrationsList)
	s.api(mux, "GET /api/cache", needRead, s.cacheStats)
	s.api(mux, "POST /api/cache/clear", needWrite, s.cacheClear)
	s.api(mux, "PUT /api/config", needWrite, s.writable(s.putConfig))
	s.api(mux, "PUT /api/connectors/{name}", needWrite, s.writable(s.putConnector))
	s.api(mux, "DELETE /api/connectors/{name}", needWrite, s.writable(s.deleteConnector))
	s.api(mux, "POST /api/preview", needRead, s.previewSections)
	s.api(mux, "POST /api/preview/connector", needRead, s.previewConnector)
	s.api(mux, "POST /api/test/provider", needWrite, s.testProvider)
	s.api(mux, "POST /api/test/ref", needWrite, s.testRef)
	s.api(mux, "POST /api/callers/{name}/revoke", needWrite, s.writable(s.revokeCaller))
	s.api(mux, "GET /api/approvals", needRead, s.approvalsList)
	s.api(mux, "POST /api/approvals/{id}/approve", needApprove, s.writable(s.approve))
	s.api(mux, "POST /api/approvals/{id}/deny", needApprove, s.writable(s.deny))
	s.api(mux, "DELETE /api/approvals/grants/{id}", needApprove, s.writable(s.revokeGrant))
	s.api(mux, "GET /api/audit", needRead, s.auditList)
	s.api(mux, "POST /api/audit/verify", needRead, s.auditVerify)
	mux.HandleFunc("GET /api/openapi.json", s.openAPI)
	mux.HandleFunc("GET /api/docs", func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/apidocs/", http.StatusFound) })
	return s.secureHeaders(mux)
}

// docsConnectSrc is the connect-src of the API docs page: its own origin, plus the origin of the OAuth
// token endpoint when the management API is on. Swagger UI's Authorize dialog POSTs to that endpoint from
// the browser, which a bare 'self' would block whenever the identity provider is not on the gateway's origin.
func (s *Server) docsConnectSrc() string {
	cfg := s.App.State().Cfg.Admin.API
	if !cfg.Enabled() {
		return "'self'"
	}
	_, tokenURL := s.endpoints(cfg)
	u, err := url.Parse(tokenURL)
	if err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") {
		return "'self'"
	}
	return "'self' " + u.Scheme + "://" + u.Host
}

func (s *Server) secureHeaders(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		csp := "default-src 'self'; style-src 'self' 'unsafe-inline'; frame-ancestors 'none'"
		if strings.HasPrefix(r.URL.Path, "/apidocs/") {
			csp = "default-src 'self'; img-src 'self' data:; font-src 'self' data:; connect-src " + s.docsConnectSrc() + "; style-src 'self' 'unsafe-inline'; frame-ancestors 'none'" // Swagger UI's CSS uses data: images
		}
		w.Header().Set("Content-Security-Policy", csp)
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Cache-Control", "no-store")
		h.ServeHTTP(w, r)
	})
}

func jsonOut(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(v)
}

func jerr(w http.ResponseWriter, code int, msg string) {
	jsonOut(w, code, map[string]string{"error": msg})
}

// ---------- auth ----------

func (s *Server) adminToken() (string, error) {
	c := s.App.State().Cfg.Admin
	if c.TokenEnv != "" {
		if v := os.Getenv(c.TokenEnv); v != "" {
			return v, nil
		}
	}
	if c.TokenFile != "" {
		b, err := os.ReadFile(c.TokenFile)
		if err == nil {
			return strings.TrimSpace(string(b)), nil
		}
	}
	return "", fmt.Errorf("admin token is not available")
}

func clientIP(r *http.Request) string {
	h, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return h
}

// clientAddr is who a console request is from, for the lockout and the audit log. Behind a reverse
// proxy listed in trusted_proxies it is the client the proxy saw (so one noisy client cannot lock out
// everyone sharing the proxy's address); a malformed forwarding header falls back to the peer, so it
// cannot be used to dodge the lockout.
func (s *Server) clientAddr(r *http.Request) string {
	if nets := s.App.State().Cfg.TrustedNets(); len(nets) > 0 {
		if ip := identity.ClientIPFor(nets, r); ip != nil {
			return ip.String()
		}
	}
	return clientIP(r)
}

// maxTrackedFailures bounds the failed-login table: addresses that stop trying are forgotten.
const maxTrackedFailures = 10000

func (s *Server) login(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("X-Requested-With") != "ccgw" {
		jerr(w, 400, "missing header")
		return
	}
	ip := s.clientAddr(r)
	if s.lockedOut(ip) {
		jerr(w, 429, "too many attempts; wait a minute")
		return
	}
	var body struct{ Token string }
	_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&body) // a bad body just yields an empty token below
	want, err := s.adminToken()
	if err != nil || body.Token == "" || subtle.ConstantTimeCompare([]byte(body.Token), []byte(want)) != 1 {
		s.noteFailure(ip)
		s.App.Audit.Log(audit.Event{Kind: "admin", Outcome: "denied", Detail: "login failed", Caller: ip})
		jerr(w, 401, "invalid token")
		return
	}
	s.startSession(w, breakGlassWho, permAll, breakGlassTTL)
	s.App.Audit.Log(audit.Event{Kind: "admin", Outcome: "ok", Detail: "login", Caller: ip})
	jsonOut(w, 200, map[string]bool{"ok": true})
}

// lockedOut reports whether an address has failed to sign in too often in the last minute (five times),
// and tidies the failure table as it goes.
func (s *Server) lockedOut(ip string) bool {
	s.sessMu.Lock()
	if len(s.fails) > 1000 { // forget addresses whose failures have all aged out
		for k, ts := range s.fails {
			if k != ip && time.Since(ts[len(ts)-1]) >= time.Minute {
				delete(s.fails, k)
			}
		}
		for k := range s.fails { // still too many (a flood from many addresses): make room, never grow without bound
			if len(s.fails) <= maxTrackedFailures {
				break
			}
			if k != ip {
				delete(s.fails, k)
			}
		}
	}
	recent := s.fails[ip][:0]
	for _, t := range s.fails[ip] {
		if time.Since(t) < time.Minute {
			recent = append(recent, t)
		}
	}
	if len(recent) == 0 {
		delete(s.fails, ip)
	} else {
		s.fails[ip] = recent
	}
	for id, sess := range s.sessions { // drop expired sessions
		if time.Now().After(sess.exp) {
			delete(s.sessions, id)
		}
	}
	locked := len(recent) >= 5
	s.sessMu.Unlock()
	return locked
}

// noteFailure counts a failed sign-in or adapter call against an address.
func (s *Server) noteFailure(ip string) {
	s.sessMu.Lock()
	s.fails[ip] = append(s.fails[ip], time.Now())
	s.sessMu.Unlock()
}

func (s *Server) valid(r *http.Request) bool {
	_, ok := s.sessionOf(r)
	return ok
}

// sessionOf returns the console session of a request, if it has a live one.
func (s *Server) sessionOf(r *http.Request) (session, bool) {
	c, err := r.Cookie("ccgw_session")
	if err != nil {
		return session{}, false
	}
	s.sessMu.Lock()
	defer s.sessMu.Unlock()
	sess, ok := s.sessions[c.Value]
	if !ok || time.Now().After(sess.exp) {
		delete(s.sessions, c.Value)
		return session{}, false
	}
	return sess, true
}

// startSession creates a console session that lasts ttl and may do what perms allows, and sets its cookie.
func (s *Server) startSession(w http.ResponseWriter, who string, perms perm, ttl time.Duration, ids ...string) {
	id := randToken(32)
	norm := make([]string, 0, len(ids)) // in the form the assignments use, so a revoke finds this session
	for _, raw := range ids {
		if n, err := rolestore.Normalize(raw); err == nil {
			norm = append(norm, n)
		}
	}
	s.sessMu.Lock()
	s.sessions[id] = session{exp: time.Now().Add(ttl), who: who, perms: perms, ids: norm}
	s.sessMu.Unlock()
	http.SetCookie(w, s.cookieFor("ccgw_session", id, "/", int(ttl/time.Second), http.SameSiteStrictMode))
}

// who names the signed-in admin for audit records, falling back to the client address.
func (s *Server) who(r *http.Request) string {
	if p, ok := principalOf(r); ok {
		return p.who
	}
	if c, err := r.Cookie("ccgw_session"); err == nil {
		s.sessMu.Lock()
		defer s.sessMu.Unlock()
		if sess, ok := s.sessions[c.Value]; ok && time.Now().Before(sess.exp) {
			return sess.who
		}
	}
	return clientIP(r)
}

func (s *Server) auth(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !s.valid(r) {
			jerr(w, 401, "not signed in")
			return
		}
		if r.Method != http.MethodGet && r.Header.Get("X-Requested-With") != "ccgw" {
			jerr(w, 400, "missing header")
			return
		}
		h(w, r)
	}
}

func (s *Server) logout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie("ccgw_session"); err == nil {
		s.sessMu.Lock()
		delete(s.sessions, c.Value)
		s.sessMu.Unlock()
	}
	jsonOut(w, 200, map[string]bool{"ok": true})
}

// ---------- yaml<->json helpers ----------

func toMap(v any) (any, error) {
	b, err := yaml.Marshal(v)
	if err != nil {
		return nil, err
	}
	var out any
	return out, yaml.Unmarshal(b, &out)
}

func fromJSON(raw []byte, into any) error {
	var m any
	if err := json.Unmarshal(raw, &m); err != nil {
		return err
	}
	b, err := yaml.Marshal(m)
	if err != nil {
		return err
	}
	dec := yaml.NewDecoder(strings.NewReader(string(b)))
	dec.KnownFields(true)
	return dec.Decode(into)
}

// ---------- state ----------

// sectionsVersion identifies the console-managed sections (Safes, callers, CCP accounts) as they are
// now. A save that names the version it was made from is refused if they have changed since, so an
// old browser tab (or a script) cannot silently undo someone else's change, such as a caller that was
// just disabled.
func sectionsVersion(p []config.ProviderConfig, c []config.Caller, a []config.CCPAccount) string {
	b, _ := json.Marshal(struct {
		P []config.ProviderConfig
		C []config.Caller
		A []config.CCPAccount
	}{p, c, a})
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:12])
}

func (s *Server) state(w http.ResponseWriter, r *http.Request) {
	st := s.App.State()
	cfg := st.Cfg
	prov, _ := toMap(cfg.Providers)
	callers, _ := toMap(cfg.Callers)
	accts, _ := toMap(cfg.Accounts)
	var conns []any
	for _, c := range st.Conns.All() {
		m, _ := toMap(c)
		conns = append(conns, m)
	}
	jsonOut(w, 200, map[string]any{
		"providers": prov, "callers": callers, "ccp_accounts": accts, "connectors": conns,
		"me": s.who(r), "role": s.roleOf(r), "can_write": s.can(r, needWrite), "can_approve": s.can(r, needApprove), "read_only": cfg.Admin.ReadOnly, "version": version.Info(), "platform": runtime.GOOS, "listeners": map[string]string{"ccp": cfg.CCP.Listen, "proxy": cfg.Proxy.Listen, "reverse": cfg.Reverse.Listen, "reverse_oauth": strconv.FormatBool(cfg.Reverse.OAuth != nil), "admin": cfg.Admin.Listen},
		"schema": Schema, "audit_enabled": cfg.AuditFile != "",
		"theme_warnings": cfg.Admin.Theme.Resolve().Warnings,
		"config_version": sectionsVersion(cfg.Providers, cfg.Callers, cfg.Accounts),
	})
}

// theme serves the console's colors and product name before sign-in, so the sign-in page matches. It holds
// nothing but validated #RRGGBB values and a plain-text name.
func (s *Server) theme(w http.ResponseWriter, _ *http.Request) {
	jsonOut(w, 200, s.App.State().Cfg.Admin.Theme.Resolve())
}

// ---------- guardrails ----------

// checkNoInlineSecrets rejects literal credential values in provider options.
func checkNoInlineSecrets(opts map[string]any) error {
	for _, k := range provider.InlineSecretKeys {
		if v, ok := opts[k]; ok && v != nil && v != "" {
			return fmt.Errorf("%q must not be entered as a value: use %s_env (environment variable name) or %s_file (path to a file) so the gateway never stores secrets", k, k, k)
		}
	}
	return nil
}

// ---------- config writes ----------

func (s *Server) writeAtomic(path string, data []byte) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil { //nolint:gosec // path is the operator-configured config/connector location, not request input
		return err
	}
	return os.Rename(tmp, path)
}

func (s *Server) putConfig(w http.ResponseWriter, r *http.Request) {
	raw := mustRead(w, r)
	if raw == nil {
		return
	}
	var in struct {
		Providers []config.ProviderConfig `yaml:"providers"`
		Callers   []config.Caller         `yaml:"callers"`
		Accounts  []config.CCPAccount     `yaml:"ccp_accounts"`
	}
	if err := fromJSON(raw, &in); err != nil {
		jerr(w, 400, "invalid config: "+err.Error())
		return
	}
	for _, p := range in.Providers {
		if err := checkNoInlineSecrets(p.Options); err != nil {
			jerr(w, 400, fmt.Sprintf("provider %s: %v", p.Name, err))
			return
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	cur, err := config.Load(s.App.Path)
	if err != nil {
		jerr(w, 500, err.Error())
		return
	}
	// A save made from a version of the configuration that is no longer current would overwrite what
	// someone else changed in between. The console always says which version it started from.
	if want := strings.Trim(r.Header.Get("If-Match"), `" `); want != "" {
		if have := sectionsVersion(cur.Providers, cur.Callers, cur.Accounts); want != have {
			s.App.Audit.Log(audit.Event{Kind: "admin", Outcome: "denied", Detail: "config save refused: it was made from an out-of-date version", Caller: s.who(r)})
			jerr(w, 409, "the configuration has changed since you loaded it: reload it (GET /api/state), review the change and save again")
			return
		}
	}
	prev, _ := os.ReadFile(s.App.Path)
	next := *cur
	next.Providers, next.Callers, next.Accounts = in.Providers, in.Callers, in.Accounts
	// Edit only the console-managed sections; comments and everything else stay.
	data, err := config.MergeSections(prev, &next)
	if err != nil {
		jerr(w, 500, err.Error())
		return
	}
	// Validate by reparsing and building a throwaway runtime before touching disk.
	var check config.Config
	if err := yaml.Unmarshal(data, &check); err != nil {
		jerr(w, 400, err.Error())
		return
	}
	if err := check.Validate(); err != nil {
		jerr(w, 400, err.Error())
		return
	}
	cand, err := app.Build(&check, s.App.Audit)
	if err != nil {
		jerr(w, 400, err.Error())
		return
	}
	cand.Broker.Close()

	if err := os.WriteFile(s.App.Path+".bak", prev, 0o600); err != nil { //nolint:gosec // operator-configured config path, not request input
		jerr(w, 500, "cannot write backup, config not changed: "+err.Error())
		return
	}
	if err := s.writeAtomic(s.App.Path, data); err != nil {
		jerr(w, 500, err.Error())
		return
	}
	if err := s.App.Load(); err != nil {
		if rerr := s.writeAtomic(s.App.Path, prev); rerr != nil { // roll back
			jerr(w, 500, "reload failed AND rollback failed (restore config.yaml.bak by hand): "+rerr.Error())
			return
		}
		jerr(w, 500, "reload failed, rolled back: "+err.Error())
		return
	}
	s.App.Audit.Log(audit.Event{Kind: "admin", Outcome: "ok", Detail: "config updated", Caller: s.who(r)})
	nc := s.App.State().Cfg
	jsonOut(w, 200, map[string]any{"ok": true, "config_version": sectionsVersion(nc.Providers, nc.Callers, nc.Accounts)})
}

func mustRead(w http.ResponseWriter, r *http.Request) []byte {
	var buf strings.Builder
	sc := bufio.NewReader(http.MaxBytesReader(w, r.Body, 1<<20))
	if _, err := sc.WriteTo(&buf); err != nil {
		jerr(w, 413, "body too large")
		return nil
	}
	return []byte(buf.String())
}

func (s *Server) connPath(name string) (string, bool) {
	dir := s.App.State().Cfg.Connectors
	if dir == "" || !nameRe.MatchString(name) {
		return "", false
	}
	return filepath.Join(dir, name+".yaml"), true
}

func (s *Server) putConnector(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	path, ok := s.connPath(name)
	if !ok {
		jerr(w, 400, "invalid connector name (lowercase letters, digits, - and _) or connectors_dir not set")
		return
	}
	raw := mustRead(w, r)
	if raw == nil {
		return
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		jerr(w, 400, err.Error())
		return
	}
	m["name"] = name
	data, err := yaml.Marshal(m)
	if err != nil {
		jerr(w, 400, err.Error())
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	prev, readErr := os.ReadFile(path)
	if err := s.writeAtomic(path, data); err != nil {
		jerr(w, 500, err.Error())
		return
	}
	if err := s.App.Load(); err != nil {
		var rerr error
		if readErr == nil { // there was a previous version: restore it
			rerr = s.writeAtomic(path, prev)
		} else { // brand new connector: remove it
			rerr = os.Remove(path)
		}
		if rerr != nil {
			jerr(w, 500, "connector rejected ("+err.Error()+") AND rollback failed: "+rerr.Error())
			return
		}
		jerr(w, 400, err.Error())
		return
	}
	s.App.Audit.Log(audit.Event{Kind: "admin", Outcome: "ok", Detail: "connector saved: " + name, Caller: s.who(r)})
	jsonOut(w, 200, map[string]bool{"ok": true})
}

func (s *Server) deleteConnector(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	path, ok := s.connPath(name)
	if !ok {
		jerr(w, 400, "invalid connector name")
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	prev, err := os.ReadFile(path)
	if err != nil {
		jerr(w, 404, "connector not found (it may live in a differently named file)")
		return
	}
	if err := os.Remove(path); err != nil {
		jerr(w, 500, err.Error())
		return
	}
	if err := s.App.Load(); err != nil {
		if rerr := s.writeAtomic(path, prev); rerr != nil {
			jerr(w, 500, err.Error()+" AND restoring the connector failed: "+rerr.Error())
			return
		}
		jerr(w, 500, err.Error())
		return
	}
	s.App.Audit.Log(audit.Event{Kind: "admin", Outcome: "ok", Detail: "connector deleted: " + name, Caller: s.who(r)})
	jsonOut(w, 200, map[string]bool{"ok": true})
}

// ---------- tests ----------

func (s *Server) testProvider(w http.ResponseWriter, r *http.Request) {
	raw := mustRead(w, r)
	if raw == nil {
		return
	}
	var in struct {
		Type, Name string
		Options    map[string]any
	}
	if err := json.Unmarshal(raw, &in); err != nil {
		jerr(w, 400, err.Error())
		return
	}
	if cfg := s.App.State().Cfg; cfg.Admin.ReadOnly {
		// A test sends the Safe's credential (read from the environment or a file) to the Safe's URL. In
		// read-only mode nobody may change the configuration, so nobody may aim that at a URL or a variable
		// of their choosing either: only a Safe already in the configuration is tested, exactly as saved.
		var saved *config.ProviderConfig
		for i := range cfg.Providers {
			if cfg.Providers[i].Name == in.Name {
				saved = &cfg.Providers[i]
			}
		}
		if saved == nil {
			s.App.Audit.Log(audit.Event{Kind: "admin", Outcome: "denied", Detail: "provider test refused: not a saved Safe, console is read-only", Caller: s.who(r)})
			jerr(w, 403, "this console is read-only: only a Safe that is already in the configuration can be tested")
			return
		}
		in.Type, in.Options = saved.Type, saved.Options
	}
	if err := checkNoInlineSecrets(in.Options); err != nil {
		jerr(w, 400, err.Error())
		return
	}
	p, err := provider.New(in.Type, in.Name, in.Options)
	if err != nil {
		jsonOut(w, 200, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	pg, ok := p.(provider.Pinger)
	if !ok {
		jsonOut(w, 200, map[string]any{"ok": false, "error": "this provider cannot be tested"})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	if err := pg.Ping(ctx); err != nil {
		jsonOut(w, 200, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	jsonOut(w, 200, map[string]any{"ok": true})
}

// testRef reads a secret through a saved provider and reports ONLY field names.
func (s *Server) testRef(w http.ResponseWriter, r *http.Request) {
	raw := mustRead(w, r)
	if raw == nil {
		return
	}
	var in struct {
		Provider string
		Ref      map[string]string
	}
	if err := json.Unmarshal(raw, &in); err != nil {
		jerr(w, 400, err.Error())
		return
	}
	st := s.App.State()
	if !st.Broker.Has(in.Provider) {
		jerr(w, 400, "unknown provider; save it first")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	fields, err := st.Broker.Get(ctx, in.Provider, provider.Ref(in.Ref))
	s.App.Audit.Log(audit.Event{Kind: "admin", Provider: in.Provider, Ref: in.Ref, Caller: s.who(r),
		Outcome: map[bool]string{true: "ok", false: "error"}[err == nil], Detail: "test secret reference"})
	if err != nil {
		jsonOut(w, 200, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	names := make([]string, 0, len(fields))
	for k, v := range fields {
		if v != "" {
			names = append(names, k)
		}
	}
	jsonOut(w, 200, map[string]any{"ok": true, "fields": names})
}

// ---------- audit ----------

func (s *Server) auditList(w http.ResponseWriter, r *http.Request) {
	path := s.App.State().Cfg.AuditFile
	if path == "" {
		jsonOut(w, 200, []any{})
		return
	}
	all, err := audit.Tail(path, 300)
	if err != nil || all == nil {
		jsonOut(w, 200, []any{})
		return
	}
	for i, j := 0, len(all)-1; i < j; i, j = i+1, j-1 {
		all[i], all[j] = all[j], all[i]
	}
	jsonOut(w, 200, all)
}

func (s *Server) auditVerify(w http.ResponseWriter, r *http.Request) {
	path := s.App.State().Cfg.AuditFile
	if path == "" {
		jerr(w, 400, "audit_file is not configured")
		return
	}
	n, err := audit.Verify(path)
	if err != nil {
		jsonOut(w, 200, map[string]any{"ok": false, "records": n, "error": err.Error()})
		return
	}
	jsonOut(w, 200, map[string]any{"ok": true, "records": n})
}

// integrationsList serves the embedded catalog (the same files the docs are generated from).
func (s *Server) integrationsList(w http.ResponseWriter, _ *http.Request) {
	entries, err := integrations.Load()
	if err != nil {
		jerr(w, 500, "integration catalog: "+err.Error())
		return
	}
	out := make([]any, 0, len(entries))
	for _, e := range entries {
		m, err := toMap(e)
		if err != nil {
			jerr(w, 500, err.Error())
			return
		}
		out = append(out, m)
	}
	jsonOut(w, 200, out)
}

// ---------- cache ----------

func policyView(p broker.Policy) map[string]any {
	ttl := "off"
	if p.TTL > 0 {
		ttl = p.TTL.String()
	}
	ahead := "off"
	if p.RefreshAhead > 0 {
		ahead = p.RefreshAhead.String()
	}
	stale := "off"
	if p.StaleIfError > 0 {
		stale = p.StaleIfError.String()
	}
	neg := "off"
	if p.NegativeTTL > 0 {
		neg = p.NegativeTTL.String()
	}
	return map[string]any{"ttl": ttl, "refresh_ahead": ahead, "conditional": p.Conditional, "stale_if_error": stale, "negative_ttl": neg}
}

// cacheStats reports counters, a value-free listing of cached entries, and the effective
// policy of every Safe, connector and CCP account.
func (s *Server) cacheStats(w http.ResponseWriter, _ *http.Request) {
	st := s.App.State()
	safes := []any{}
	for _, p := range st.Cfg.Providers {
		v := policyView(st.Broker.Default(p.Name))
		v["name"] = p.Name
		safes = append(safes, v)
	}
	consumers := []any{}
	add := func(kind, name, safe string, pol broker.Policy, override config.CachePolicy) {
		v := policyView(pol)
		v["kind"], v["name"], v["safe"] = kind, name, safe
		v["overridden"] = override.TTL != "" || override.RefreshAhead != "" || override.Conditional != nil
		consumers = append(consumers, v)
	}
	for _, c := range st.Conns.All() {
		pol, _ := app.ResolvePolicy(st.Broker.Default(c.Provider), c.Cache)
		add("connector", c.Name, c.Provider, pol, c.Cache)
	}
	for _, a := range st.Cfg.Accounts {
		pol, _ := app.ResolvePolicy(st.Broker.Default(a.Provider), a.Cache)
		add("ccp account", a.Safe+"/"+a.Object, a.Provider, pol, a.Cache)
	}
	jsonOut(w, 200, map[string]any{"stats": st.Broker.Stats(), "safes": safes, "consumers": consumers})
}

// cacheClear drops cached values (every Safe, or just the named one), revoking any leases.
func (s *Server) cacheClear(w http.ResponseWriter, r *http.Request) {
	raw := mustRead(w, r)
	if raw == nil {
		return
	}
	var in struct{ Safe string }
	if len(strings.TrimSpace(string(raw))) > 0 {
		if err := json.Unmarshal(raw, &in); err != nil {
			jerr(w, 400, err.Error())
			return
		}
	}
	st := s.App.State()
	if in.Safe != "" && !st.Broker.Has(in.Safe) {
		jerr(w, 400, "unknown safe")
		return
	}
	n := st.Broker.Clear(in.Safe)
	target := in.Safe
	if target == "" {
		target = "all safes"
	}
	s.App.Audit.Log(audit.Event{Kind: "admin", Outcome: "ok", Provider: in.Safe, Caller: s.who(r),
		Detail: fmt.Sprintf("cache cleared: %s (%d entries)", target, n)})
	jsonOut(w, 200, map[string]int{"cleared": n})
}

// ---------- read-only mode and YAML preview ----------

const readOnlyMsg = "this gateway's configuration is managed outside the console (read-only mode): change it where it is kept, for example a Kubernetes ConfigMap or your Helm values. Use Copy YAML to get the text for what you tried here."

// writable refuses configuration writes when the console is read-only. Testing a connection
// or a secret reference, clearing the cache and previewing YAML still work.
func (s *Server) writable(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if s.App.State().Cfg.Admin.ReadOnly {
			s.App.Audit.Log(audit.Event{Kind: "admin", Outcome: "denied", Detail: "write refused: console is read-only", Caller: s.who(r)})
			jerr(w, 403, readOnlyMsg)
			return
		}
		h(w, r)
	}
}

// previewSections renders safes, callers and CCP accounts as the YAML to put in config.yaml,
// applying the same rules as a save (no literal secrets, valid structure) but writing nothing.
func (s *Server) previewSections(w http.ResponseWriter, r *http.Request) {
	raw := mustRead(w, r)
	if raw == nil {
		return
	}
	var in struct {
		Providers []config.ProviderConfig `yaml:"providers,omitempty"`
		Callers   []config.Caller         `yaml:"callers,omitempty"`
		Accounts  []config.CCPAccount     `yaml:"ccp_accounts,omitempty"`
	}
	if err := fromJSON(raw, &in); err != nil {
		jerr(w, 400, "invalid: "+err.Error())
		return
	}
	for _, p := range in.Providers {
		if err := checkNoInlineSecrets(p.Options); err != nil {
			jerr(w, 400, fmt.Sprintf("safe %s: %v", p.Name, err))
			return
		}
	}
	b, err := marshal2(&in)
	if err != nil {
		jerr(w, 500, err.Error())
		return
	}
	jsonOut(w, 200, map[string]string{"yaml": string(b)})
}

// previewConnector renders a connector as the contents of connectors/<name>.yaml, after
// checking it loads, so what is copied is known to be valid.
func (s *Server) previewConnector(w http.ResponseWriter, r *http.Request) {
	raw := mustRead(w, r)
	if raw == nil {
		return
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		jerr(w, 400, err.Error())
		return
	}
	name, _ := m["name"].(string)
	if !nameRe.MatchString(name) {
		jerr(w, 400, "invalid connector name (lowercase letters, digits, - and _)")
		return
	}
	data, err := marshal2(m)
	if err != nil {
		jerr(w, 400, err.Error())
		return
	}
	dir, err := os.MkdirTemp("", "ccgw-preview-")
	if err != nil {
		jerr(w, 500, err.Error())
		return
	}
	defer func() { _ = os.RemoveAll(dir) }()
	if err := os.WriteFile(filepath.Join(dir, name+".yaml"), data, 0o600); err != nil {
		jerr(w, 500, err.Error())
		return
	}
	if _, err := connector.Load(dir); err != nil {
		jerr(w, 400, err.Error())
		return
	}
	jsonOut(w, 200, map[string]string{"yaml": string(data), "file": "connectors/" + name + ".yaml"})
}

// marshal2 renders YAML with two-space indentation, matching the shipped examples.
func marshal2(v any) ([]byte, error) {
	var b bytes.Buffer
	enc := yaml.NewEncoder(&b)
	enc.SetIndent(2)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return b.Bytes(), enc.Close()
}
