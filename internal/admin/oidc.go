package admin

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"

	"github.com/Weaverlab-xyz/Credential-Gateway/internal/audit"
	"github.com/Weaverlab-xyz/Credential-Gateway/internal/config"
)

// SSO uses the OIDC authorization-code flow with PKCE as a public client, so no
// client secret is ever configured or stored. Safeguards:
//   - state is single use, expires in 10 minutes, and is bound to the browser that
//     started the login by a cookie (prevents login CSRF / session fixation);
//   - the ID token's signature, issuer, audience and expiry are verified by
//     go-oidc, and its nonce must match the one sent;
//   - authorization is default deny: an admin group claim, or an allowlist of
//     immutable subjects / verified emails. Having an account at the IdP is not enough.

const (
	oidcCookie   = "ccgw_oidc"
	oidcStateTTL = 10 * time.Minute
)

// maxPendingPerIP is how many unfinished sign-ins one address may have at once.
const maxPendingPerIP = 20

type pendingLogin struct {
	verifier, nonce string
	exp             time.Time
	ip              string // who started it, so one address cannot use up every slot
}

type oidcAuth struct {
	cfg    config.OIDCConfig
	secure bool

	mu       sync.Mutex
	provider *oidc.Provider
	pending  map[string]pendingLogin
}

func newOIDC(cfg config.OIDCConfig, secure bool) *oidcAuth {
	return &oidcAuth{cfg: cfg, secure: secure, pending: map[string]pendingLogin{}}
}

func randToken(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err) // the OS random source failing is unrecoverable
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

// discover resolves the IdP lazily so an IdP outage cannot stop the gateway
// from starting; it is retried on the next login attempt.
func (o *oidcAuth) discover(ctx context.Context) (*oidc.Provider, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.provider != nil {
		return o.provider, nil
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	p, err := oidc.NewProvider(ctx, o.cfg.Issuer)
	if err != nil {
		return nil, err
	}
	o.provider = p
	return p, nil
}

func (o *oidcAuth) oauthConfig(p *oidc.Provider) *oauth2.Config {
	scopes := o.cfg.Scopes
	if len(scopes) == 0 {
		scopes = []string{"profile", "email"}
	}
	hasOpenID := false
	for _, s := range scopes {
		hasOpenID = hasOpenID || s == oidc.ScopeOpenID
	}
	if !hasOpenID {
		scopes = append([]string{oidc.ScopeOpenID}, scopes...)
	}
	return &oauth2.Config{ClientID: o.cfg.ClientID, Endpoint: p.Endpoint(), RedirectURL: o.cfg.RedirectURL, Scopes: scopes}
}

// authorize applies the default-deny admin rules to verified ID token claims.
// It returns a display identity and whether the user may administer the gateway.
//
// What the user may do depends on how they were admitted:
//   - reader_group: read only;
//   - approver_group: read and approve (approvals, not configuration);
//   - admin_group: read and change configuration, and approve too unless approver_group is set, so that
//     separating the two duties is a matter of configuring that group;
//   - allowed_subjects and allowed_emails: everything, as they always did.
//
// A user who matches several rules gets the union.
func (o *oidcAuth) authorize(claims map[string]any) (who string, perms perm, ok bool) {
	email, _ := claims["email"].(string)
	sub, _ := claims["sub"].(string)
	who = email
	if who == "" {
		who = sub
	}

	if o.cfg.GroupClaim != "" {
		member := func(g string) bool {
			if g == "" {
				return false
			}
			switch v := claims[o.cfg.GroupClaim].(type) {
			case string:
				return v == g
			case []any:
				for _, x := range v {
					if s, _ := x.(string); s == g {
						return true
					}
				}
			}
			return false
		}
		sep := o.cfg.ApproverGroup != ""
		if member(o.cfg.AdminGroup) {
			perms |= permsForRole("administrator", sep)
		}
		if member(o.cfg.ApproverGroup) {
			perms |= permsForRole("approver", sep)
		}
		if member(o.cfg.ReaderGroup) {
			perms |= permsForRole("reader", sep)
		}
	}
	for _, s := range o.cfg.AllowedSubjects {
		if sub != "" && subtle.ConstantTimeCompare([]byte(s), []byte(sub)) == 1 {
			return who, permAll, true
		}
	}
	if email != "" {
		verified := claims["email_verified"] == true
		if v, isStr := claims["email_verified"].(string); isStr {
			verified = strings.EqualFold(v, "true")
		}
		if verified || o.cfg.AllowUnverifiedEmail {
			for _, e := range o.cfg.AllowedEmails {
				if strings.EqualFold(e, email) {
					return who, permAll, true
				}
			}
		}
	}
	return who, perms, perms != 0
}

func (s *Server) cookieFor(name, value, path string, maxAge int, site http.SameSite) *http.Cookie {
	return &http.Cookie{ //nolint:gosec // Secure is true unless admin.insecure_http (loopback lab only)
		Name: name, Value: value, Path: path, HttpOnly: true, SameSite: site, MaxAge: maxAge,
		Secure: !s.App.State().Cfg.Admin.Insecure,
	}
}

func (s *Server) loginOptions(w http.ResponseWriter, _ *http.Request) {
	a := s.App.State().Cfg.Admin
	jsonOut(w, 200, map[string]bool{"sso": s.oidc != nil, "token": a.TokenEnv != "" || a.TokenFile != ""})
}

func (s *Server) oidcLogin(w http.ResponseWriter, r *http.Request) {
	if s.oidc == nil {
		http.NotFound(w, r)
		return
	}
	p, err := s.oidc.discover(r.Context())
	if err != nil {
		s.App.Audit.Log(audit.Event{Kind: "admin", Outcome: "error", Detail: "sso: identity provider discovery failed", Caller: s.clientAddr(r)})
		http.Error(w, "the identity provider is unavailable; try again or use the admin token", http.StatusBadGateway)
		return
	}
	state, nonce, verifier := randToken(32), randToken(32), oauth2.GenerateVerifier()
	s.oidc.mu.Lock()
	for k, v := range s.oidc.pending { // drop expired attempts
		if time.Now().After(v.exp) {
			delete(s.oidc.pending, k)
		}
	}
	ip := s.clientAddr(r)
	mine := 0
	for _, v := range s.oidc.pending {
		if v.ip == ip {
			mine++
		}
	}
	// bound memory against login floods, and keep one address from using every slot (which would block
	// everyone else's sign-in for the lifetime of the attempts)
	if len(s.oidc.pending) > 1000 || mine >= maxPendingPerIP {
		s.oidc.mu.Unlock()
		http.Error(w, "too many sign-in attempts; try again shortly", http.StatusTooManyRequests)
		return
	}
	s.oidc.pending[state] = pendingLogin{verifier: verifier, nonce: nonce, exp: time.Now().Add(oidcStateTTL), ip: ip}
	s.oidc.mu.Unlock()

	// Lax (not Strict) because the IdP redirects back with a top-level cross-site navigation.
	http.SetCookie(w, s.cookieFor(oidcCookie, state, "/auth", int(oidcStateTTL.Seconds()), http.SameSiteLaxMode))
	url := s.oidc.oauthConfig(p).AuthCodeURL(state, oidc.Nonce(nonce), oauth2.S256ChallengeOption(verifier))
	http.Redirect(w, r, url, http.StatusFound)
}

func (s *Server) oidcCallback(w http.ResponseWriter, r *http.Request) {
	if s.oidc == nil {
		http.NotFound(w, r)
		return
	}
	ip := s.clientAddr(r)
	fail := func(code, detail string) {
		s.App.Audit.Log(audit.Event{Kind: "admin", Outcome: "denied", Detail: "sso: " + detail, Caller: ip})
		http.Redirect(w, r, "/?error="+code, http.StatusFound)
	}
	http.SetCookie(w, s.cookieFor(oidcCookie, "", "/auth", -1, http.SameSiteLaxMode)) // single use either way

	q := r.URL.Query()
	if q.Get("error") != "" { // user cancelled or the IdP refused; never echo its text
		fail("cancelled", "identity provider returned an error")
		return
	}
	state := q.Get("state")
	c, err := r.Cookie(oidcCookie)
	if err != nil || state == "" || subtle.ConstantTimeCompare([]byte(c.Value), []byte(state)) != 1 {
		// Not the browser that started this login (login CSRF) or a stale/forged callback.
		http.Error(w, "sign-in could not be verified; start again from the console", http.StatusBadRequest)
		s.App.Audit.Log(audit.Event{Kind: "admin", Outcome: "denied", Detail: "sso: state does not match this browser", Caller: ip})
		return
	}
	s.oidc.mu.Lock()
	pl, found := s.oidc.pending[state]
	delete(s.oidc.pending, state) // single use: a replayed callback finds nothing
	s.oidc.mu.Unlock()
	if !found || time.Now().After(pl.exp) {
		http.Error(w, "sign-in expired or was already used; start again", http.StatusBadRequest)
		s.App.Audit.Log(audit.Event{Kind: "admin", Outcome: "denied", Detail: "sso: unknown, expired or replayed state", Caller: ip})
		return
	}
	code := q.Get("code")
	if code == "" {
		fail("failed", "callback without a code")
		return
	}
	p, err := s.oidc.discover(r.Context())
	if err != nil {
		fail("failed", "identity provider discovery failed")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	tok, err := s.oidc.oauthConfig(p).Exchange(ctx, code, oauth2.VerifierOption(pl.verifier))
	if err != nil {
		fail("failed", "code exchange failed")
		return
	}
	raw, _ := tok.Extra("id_token").(string)
	if raw == "" {
		fail("failed", "no id_token returned")
		return
	}
	idt, err := p.Verifier(&oidc.Config{ClientID: s.oidc.cfg.ClientID}).Verify(ctx, raw)
	if err != nil { // signature, issuer, audience, expiry
		fail("failed", "id_token verification failed")
		return
	}
	if subtle.ConstantTimeCompare([]byte(idt.Nonce), []byte(pl.nonce)) != 1 {
		fail("failed", "nonce mismatch")
		return
	}
	var claims map[string]any
	if err := idt.Claims(&claims); err != nil {
		fail("failed", "unreadable claims")
		return
	}
	who, perms, ok := s.oidc.authorize(claims)
	ids := signInIDs(claims, s.oidc.cfg.AllowUnverifiedEmail)
	if extra := s.assigned(ids); extra != 0 { // roles an access manager assigned this person
		perms |= extra
		ok = true
	}
	if !ok {
		s.App.Audit.Log(audit.Event{Kind: "admin", Outcome: "denied", Detail: "sso: user is not an authorized admin", Caller: who})
		http.Redirect(w, r, "/?error=denied", http.StatusFound)
		return
	}
	s.recordSignIn(claims, ids)
	s.startSession(w, who, perms, s.App.State().Cfg.Admin.OIDC.SessionLife(), ids...)
	s.App.Audit.Log(audit.Event{Kind: "admin", Outcome: "ok", Detail: "sso login as " + roleName(perms), Caller: who})
	http.Redirect(w, r, "/", http.StatusFound) // fixed destination: no open redirect
}

// signInIDs are the identifiers an access manager may know a person by: their subject, and their email
// when the identity provider vouches for it (the same rule as allowed_emails).
func signInIDs(claims map[string]any, allowUnverified bool) []string {
	var ids []string
	if sub, _ := claims["sub"].(string); sub != "" {
		ids = append(ids, sub)
	}
	if email, _ := claims["email"].(string); email != "" {
		verified := claims["email_verified"] == true
		if v, isStr := claims["email_verified"].(string); isStr {
			verified = strings.EqualFold(v, "true")
		}
		if verified || allowUnverified {
			ids = append(ids, strings.ToLower(email))
		}
	}
	return ids
}

// recordSignIn lets the access manager list a person who has signed in, so it can grant them a role.
func (s *Server) recordSignIn(claims map[string]any, ids []string) {
	if !s.App.State().Cfg.Admin.Entitle.Enabled() || len(ids) == 0 {
		return
	}
	st, err := s.roleStore()
	if err != nil {
		return
	}
	email, _ := claims["email"].(string)
	name, _ := claims["name"].(string)
	// Only a person with an email an access manager can match is worth listing.
	if email == "" || !strings.Contains(strings.Join(ids, " "), strings.ToLower(email)) {
		return
	}
	st.Seen(strings.ToLower(email), name, email)
}
