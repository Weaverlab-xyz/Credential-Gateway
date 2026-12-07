package admin

import (
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/Weaverlab-xyz/Credential-Gateway/internal/audit"
	"github.com/Weaverlab-xyz/Credential-Gateway/internal/config"
	"github.com/Weaverlab-xyz/Credential-Gateway/internal/identity"
	"github.com/Weaverlab-xyz/Credential-Gateway/internal/metrics"
	"github.com/Weaverlab-xyz/Credential-Gateway/internal/rolestore"
)

// The Entitle remote-adapter API: an access manager lists the console's people and roles, and grants
// and revokes them, so who may use the console is decided where access is requested and approved.
// Everything is under /entitle/v1/ on the admin listener, apart from console sessions. See docs/entitle.md.

const (
	entitleAsset     = "credential-gateway-console"
	maxAdapterBody   = 64 << 10
	entitleRoutePath = "/entitle/v1/"
)

// roleState holds the opened assignments file.
type roleState struct {
	rsMu  sync.Mutex
	rs    *rolestore.Store
	rsKey string
}

// roleStore returns the assignments of the current configuration, opening the file when it changes.
func (s *Server) roleStore() (*rolestore.Store, error) {
	cfg := s.App.State().Cfg.Admin.Entitle
	if !cfg.Enabled() {
		return nil, errors.New("the Entitle adapter is not configured")
	}
	s.rsMu.Lock()
	defer s.rsMu.Unlock()
	if s.rs != nil && s.rsKey == cfg.File() {
		// One Store per file: a second one over the same file would overwrite the first one's changes.
		s.rs.SetMaxAge(cfg.MaxAgeDuration())
		return s.rs, nil
	}
	st, err := rolestore.Open(cfg.File(), cfg.MaxAgeDuration())
	if err != nil {
		return nil, err
	}
	s.rs, s.rsKey = st, cfg.File()
	return st, nil
}

// assigned returns the permissions a person holds through assignments made by an access manager.
func (s *Server) assigned(ids []string) perm {
	if !s.App.State().Cfg.Admin.Entitle.Enabled() {
		return 0
	}
	st, err := s.roleStore()
	if err != nil {
		return 0 // fail closed: a damaged file grants nothing
	}
	approverSeparate := s.App.State().Cfg.Admin.OIDC.ApproverGroup != ""
	var p perm
	for _, r := range st.RolesOf(ids...) {
		p |= permsForRole(r, approverSeparate)
	}
	return p
}

// dropSessions ends every live console session of a person known by any of ids and returns how many.
func (s *Server) dropSessions(ids ...string) int {
	want := map[string]bool{}
	for _, id := range ids {
		if n, err := rolestore.Normalize(id); err == nil {
			want[n] = true
		}
	}
	s.sessMu.Lock()
	defer s.sessMu.Unlock()
	n := 0
	for k, sess := range s.sessions {
		for _, id := range sess.ids {
			if want[id] {
				delete(s.sessions, k)
				n++
				break
			}
		}
	}
	return n
}

func (s *Server) registerEntitle(mux *http.ServeMux) {
	mux.HandleFunc("GET "+entitleRoutePath+"actors", s.entitle("actors", s.entActors))
	mux.HandleFunc("GET "+entitleRoutePath+"assets", s.entitle("assets", s.entAssets))
	mux.HandleFunc("GET "+entitleRoutePath+"permissions", s.entitle("permissions", s.entPermissions))
	mux.HandleFunc("GET "+entitleRoutePath+"permissions/{asset}", s.entitle("asset_permissions", s.entPermissions))
	mux.HandleFunc("POST "+entitleRoutePath+"give_access", s.entitle("give_access", s.entGive))
	mux.HandleFunc("POST "+entitleRoutePath+"revoke_access", s.entitle("revoke_access", s.entRevoke))
	mux.HandleFunc("POST "+entitleRoutePath+"check_config", s.entitle("check_config", s.entCheck))
	mux.HandleFunc("POST "+entitleRoutePath+"create_actor", s.entitle("create_actor", s.entCreateActor))
	mux.HandleFunc("POST "+entitleRoutePath+"delete_actor", s.entitle("delete_actor", s.entDeleteActor))
}

type entCall struct {
	op  string
	who string // the adapter's identity, for the audit log
	cfg config.Entitle
	st  *rolestore.Store
}

// entitle authenticates the access manager and opens the assignments before calling h.
func (s *Server) entitle(op string, h func(w http.ResponseWriter, r *http.Request, c *entCall)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		count := func(result string) {
			metrics.Default.Inc("ccgateway_entitle_requests_total", "op", op, "result", result)
		}
		cfg := s.App.State().Cfg.Admin.Entitle
		if !cfg.Enabled() {
			count("disabled")
			jerr(w, http.StatusNotFound, "not found")
			return
		}
		ip := s.clientAddr(r)
		// The adapter keeps its own failure count: bad adapter calls must not lock the console's
		// break-glass sign-in out for the same address (a proxy's, for one).
		lockKey := "entitle|" + ip
		if s.lockedOut(lockKey) {
			count("locked")
			jerr(w, http.StatusTooManyRequests, "too many failed attempts; wait a minute")
			return
		}
		who, ok := s.entitleAuth(r, cfg)
		if !ok {
			s.noteFailure(lockKey)
			s.App.Audit.Log(audit.Event{Kind: "admin", Outcome: "denied", Detail: "entitle adapter: " + op + ": credential refused", Caller: ip})
			count("denied")
			w.Header().Set("WWW-Authenticate", `Bearer realm="ccgateway-entitle"`)
			jerr(w, http.StatusUnauthorized, "invalid credential")
			return
		}
		st, err := s.roleStore()
		if err != nil {
			count("error")
			jerr(w, http.StatusServiceUnavailable, "the role assignments are not available: "+err.Error())
			return
		}
		rec := &statusRecorder{ResponseWriter: w, code: http.StatusOK}
		h(rec, r, &entCall{op: op, who: who, cfg: cfg, st: st})
		if rec.code >= 400 {
			count("error")
		} else {
			count("ok")
		}
	}
}

type statusRecorder struct {
	http.ResponseWriter
	code int
}

func (r *statusRecorder) WriteHeader(c int) { r.code = c; r.ResponseWriter.WriteHeader(c) }

// entitleAuth checks the access manager's credential and returns the name to put in the audit log.
func (s *Server) entitleAuth(r *http.Request, cfg config.Entitle) (string, bool) {
	raw := bearerToken(r)
	if raw == "" {
		return "", false
	}
	if cfg.OAuth {
		ver, api := s.verifier()
		if ver == nil {
			return "", false
		}
		tok, ok := ver.Verify(raw)
		if !ok || !tok.Scopes()[api.ScopeRolesName()] {
			return "", false
		}
		who := "oauth:" + identity.Clean(tok.Subject, 128)
		if c := tok.Client(); c != "" && c != tok.Subject {
			who += " (client " + c + ")"
		}
		return who, true
	}
	want := ""
	switch {
	case cfg.TokenEnv != "":
		want = strings.TrimSpace(os.Getenv(cfg.TokenEnv))
	case cfg.TokenFile != "":
		if b, err := os.ReadFile(cfg.TokenFile); err == nil { //nolint:gosec // operator-supplied path
			want = strings.TrimSpace(string(b))
		}
	}
	if want == "" || subtle.ConstantTimeCompare([]byte(raw), []byte(want)) != 1 {
		return "", false
	}
	// The adapter credential can make anyone an administrator: it must not also be the console's token.
	if admin, err := s.adminToken(); err == nil && subtle.ConstantTimeCompare([]byte(want), []byte(admin)) == 1 {
		return "", false
	}
	return "entitle", true
}

func data(w http.ResponseWriter, code int, v any) { jsonOut(w, code, map[string]any{"data": v}) }

func readBody(w http.ResponseWriter, r *http.Request, v any) bool {
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxAdapterBody)).Decode(v); err != nil {
		jerr(w, http.StatusBadRequest, "the request body is not valid JSON")
		return false
	}
	return true
}

type assetRef struct {
	Identifier string `json:"identifier"`
}

// checkAsset answers 400 unless the request is about the console.
func checkAsset(w http.ResponseWriter, a assetRef) bool {
	if a.Identifier != entitleAsset {
		jerr(w, http.StatusBadRequest, "unknown asset; the only asset is "+entitleAsset)
		return false
	}
	return true
}

type roleOption struct {
	Code        string   `json:"code"`
	DisplayName string   `json:"display_name"`
	Available   bool     `json:"available"`
	Permissions []string `json:"permissions"`
}

func (s *Server) roleOptions(cfg config.Entitle) []roleOption {
	approverSeparate := s.App.State().Cfg.Admin.OIDC.ApproverGroup != ""
	all := []roleOption{
		{Code: rolestore.Reader, DisplayName: "Reader", Permissions: []string{"read"}},
		{Code: rolestore.Approver, DisplayName: "Approver", Permissions: []string{"read", "approve"}},
		{Code: rolestore.Administrator, DisplayName: "Administrator", Permissions: []string{"read", "write"}},
	}
	if !approverSeparate {
		all[2].Permissions = append(all[2].Permissions, "approve")
	}
	for i := range all {
		all[i].Available = cfg.May(all[i].Code)
	}
	return all
}

func (s *Server) entAssets(w http.ResponseWriter, _ *http.Request, c *entCall) {
	data(w, 200, map[string]any{"assets": []map[string]any{{
		"identifier": entitleAsset, "name": "Credential Gateway console", "type": "application",
		"multirole": true, "role_options": s.roleOptions(c.cfg),
	}}})
}

func (s *Server) entActors(w http.ResponseWriter, _ *http.Request, c *entCall) {
	actors := []map[string]any{}
	for _, a := range c.st.Actors() {
		if a.Email == "" { // an access manager matches people by email; the rest cannot be matched
			continue
		}
		name := a.Name
		if name == "" {
			name = a.Email
		}
		m := map[string]any{"identifier": a.ID, "name": name, "type": "user", "email": a.Email}
		if !a.LastUsed.IsZero() {
			m["last_used"] = a.LastUsed.UTC().Format(time.RFC3339)
		}
		actors = append(actors, m)
	}
	data(w, 200, map[string]any{"actors": actors})
}

func (s *Server) entPermissions(w http.ResponseWriter, r *http.Request, c *entCall) {
	if a := r.PathValue("asset"); a != "" && a != entitleAsset {
		jerr(w, http.StatusBadRequest, "unknown asset; the only asset is "+entitleAsset)
		return
	}
	list := []map[string]any{}
	for _, a := range c.st.Actors() {
		if a.Email == "" { // listed in get_actors only when it has an email, so only then here
			continue
		}
		for role := range a.Roles {
			list = append(list, map[string]any{"actor_id": a.ID, "role_code": role, "direct_member": true})
		}
	}
	// Entitle's own pages spell the key both ways: send both.
	if r.PathValue("asset") != "" {
		data(w, 200, map[string]any{"actors_permissions": list, "actor_permissions": list})
		return
	}
	by := map[string]any{entitleAsset: list}
	data(w, 200, map[string]any{"actors_permissions": by, "actor_permissions": by})
}

type accessBody struct {
	Asset    assetRef `json:"asset"`
	Actor    string   `json:"actor_identifier"`
	RoleCode string   `json:"role_code"`
}

func (s *Server) entGive(w http.ResponseWriter, r *http.Request, c *entCall) {
	var b accessBody
	if !readBody(w, r, &b) || !checkAsset(w, b.Asset) {
		return
	}
	if !c.cfg.May(b.RoleCode) {
		jerr(w, http.StatusBadRequest, "the role "+b.RoleCode+" cannot be granted through this adapter")
		return
	}
	changed, err := c.st.Give(b.Actor, b.RoleCode)
	if err != nil {
		s.entError(w, c, err)
		return
	}
	detail := fmt.Sprintf("entitle: granted %s to %s", b.RoleCode, b.Actor)
	if !changed {
		detail = fmt.Sprintf("entitle: %s already held %s", b.Actor, b.RoleCode)
	}
	s.App.Audit.Log(audit.Event{Kind: "admin", Outcome: "ok", Detail: detail, Caller: c.who})
	data(w, 200, map[string]any{})
}

func (s *Server) entRevoke(w http.ResponseWriter, r *http.Request, c *entCall) {
	var b accessBody
	if !readBody(w, r, &b) || !checkAsset(w, b.Asset) {
		return
	}
	if !rolestore.ValidRole(b.RoleCode) {
		jerr(w, http.StatusBadRequest, "unknown role "+b.RoleCode)
		return
	}
	changed, err := c.st.Revoke(b.Actor, b.RoleCode)
	if err != nil {
		s.entError(w, c, err)
		return
	}
	ended := 0
	if changed {
		ended = s.dropSessions(b.Actor)
	}
	s.App.Audit.Log(audit.Event{Kind: "admin", Outcome: "ok", Caller: c.who,
		Detail: fmt.Sprintf("entitle: revoked %s from %s (held: %v; ended %d console session(s))", b.RoleCode, b.Actor, changed, ended)})
	data(w, 200, map[string]any{})
}

func (s *Server) entCheck(w http.ResponseWriter, r *http.Request, c *entCall) {
	var b struct {
		Config map[string]any `json:"config"`
	}
	_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, maxAdapterBody)).Decode(&b) // the settings live in config.yaml, not here
	if err := c.st.Writable(); err != nil {
		data(w, http.StatusBadRequest, map[string]any{"valid": false, "reason": err.Error()})
		return
	}
	data(w, 200, map[string]any{"valid": true})
}

func (s *Server) entCreateActor(w http.ResponseWriter, r *http.Request, c *entCall) {
	var b struct {
		Asset     assetRef `json:"asset"`
		Provision struct {
			Email     string `json:"email"`
			FirstName string `json:"first_name"`
			LastName  string `json:"last_name"`
		} `json:"provisioning_data"`
	}
	if !readBody(w, r, &b) || !checkAsset(w, b.Asset) {
		return
	}
	email := strings.ToLower(strings.TrimSpace(b.Provision.Email))
	if !strings.Contains(email, "@") {
		jerr(w, http.StatusBadRequest, "provisioning_data.email is required")
		return
	}
	name := strings.TrimSpace(b.Provision.FirstName + " " + b.Provision.LastName)
	if err := c.st.Create(email, name, email); err != nil {
		s.entError(w, c, err)
		return
	}
	if name == "" {
		name = email
	}
	s.App.Audit.Log(audit.Event{Kind: "admin", Outcome: "ok", Detail: "entitle: added " + email + " with no role", Caller: c.who})
	data(w, 200, map[string]any{
		"actor":      map[string]any{"email": email, "identifier": email, "name": name, "type": "user"},
		"login_info": map[string]any{"username": email},
	})
}

func (s *Server) entDeleteActor(w http.ResponseWriter, r *http.Request, c *entCall) {
	var b accessBody
	if !readBody(w, r, &b) || !checkAsset(w, b.Asset) {
		return
	}
	existed, err := c.st.Delete(b.Actor)
	if err != nil {
		s.entError(w, c, err)
		return
	}
	ended := s.dropSessions(b.Actor)
	s.App.Audit.Log(audit.Event{Kind: "admin", Outcome: "ok", Caller: c.who,
		Detail: fmt.Sprintf("entitle: removed %s (was known: %v; ended %d console session(s))", b.Actor, existed, ended)})
	data(w, 200, map[string]any{})
}

// entError answers a store failure: a bad identifier is the caller's, anything else is ours.
func (s *Server) entError(w http.ResponseWriter, c *entCall, err error) {
	switch {
	case errors.Is(err, rolestore.ErrBadID), errors.Is(err, rolestore.ErrFull):
		jerr(w, http.StatusBadRequest, err.Error())
	default:
		s.App.Audit.Log(audit.Event{Kind: "admin", Outcome: "error", Detail: "entitle adapter: " + c.op + ": " + err.Error(), Caller: c.who})
		jerr(w, http.StatusInternalServerError, "the role assignments could not be updated; see the gateway's audit log")
	}
}
