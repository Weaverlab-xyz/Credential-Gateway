// Package ccp serves a CCP-compatible REST endpoint so apps already integrated
// with CyberArk/Idira CCP can fetch credentials from any configured safe.
//
//	GET /AIMWebService/api/Accounts?AppID=&Safe=&Object=
//	-> {"Content","UserName","Address","Name","Folder","PolicyID":...}
package ccp

import (
	"encoding/json"
	"errors"
	"net/http"

	"github.com/Weaverlab-xyz/Credential-Gateway/internal/audit"
	"github.com/Weaverlab-xyz/Credential-Gateway/internal/broker"
	"github.com/Weaverlab-xyz/Credential-Gateway/internal/config"
	"github.com/Weaverlab-xyz/Credential-Gateway/internal/identity"
	"github.com/Weaverlab-xyz/Credential-Gateway/internal/provider"
)

type Handler struct {
	Cfg    *config.Config
	Broker *broker.Broker
	Audit  *audit.Logger
}

func (h *Handler) Routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/AIMWebService/api/Accounts", h.accounts)
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte("ok")) })
	return mux
}

type errBody struct {
	ErrorCode string `json:"ErrorCode"`
	ErrorMsg  string `json:"ErrorMsg"`
}

func fail(w http.ResponseWriter, status int, code, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(errBody{code, msg})
}

func (h *Handler) accounts(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		fail(w, 405, "METHOD", "GET only")
		return
	}
	q := r.URL.Query()
	appID, safe, object := q.Get("AppID"), q.Get("Safe"), q.Get("Object")
	ev := audit.Event{Kind: "ccp", Ref: map[string]string{"safe": safe, "object": object, "app_id": appID}}

	var acct *config.CCPAccount
	for i := range h.Cfg.Accounts {
		a := &h.Cfg.Accounts[i]
		if a.Safe == safe && a.Object == object {
			acct = a
			break
		}
	}
	// Unknown account and unauthorized caller get the same answer so callers
	// cannot enumerate what exists.
	matched := identity.Match(h.Cfg.Callers, r, appID)
	var caller string
	allowed := false
	if acct != nil {
		caller, allowed = identity.Allowed(matched, acct.Callers)
	}
	if !allowed {
		ev.Outcome, ev.Detail = "denied", "unknown account or caller not permitted"
		h.Audit.Log(ev)
		fail(w, 403, "APPAP008E", "Account not found or access denied")
		return
	}
	ev.Caller, ev.Provider = caller, acct.Provider

	fields, err := h.Broker.Get(r.Context(), acct.Provider, provider.Ref(acct.Ref))
	if err != nil {
		ev.Outcome, ev.Detail = "error", errKind(err)
		h.Audit.Log(ev)
		status := 502
		switch {
		case errors.Is(err, provider.ErrNotFound):
			status = 404
		case errors.Is(err, provider.ErrRateLimited):
			status = 503
		}
		fail(w, status, "APPAP004E", "Credential unavailable: "+errKind(err))
		return
	}
	ev.Outcome = "ok"
	h.Audit.Log(ev)

	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	content := fields["password"]
	if content == "" { // Secrets Safe text / file secrets
		if content = fields["text"]; content == "" {
			content = fields["content"]
		}
	}
	json.NewEncoder(w).Encode(map[string]any{
		"Content":  content,
		"UserName": fields["username"],
		"Address":  fields["address"],
		"Name":     object,
		"Folder":   safe,
	})
}

// errKind yields a short, secret-free description of a provider error.
func errKind(err error) string {
	switch {
	case errors.Is(err, provider.ErrNotFound):
		return "not found in safe"
	case errors.Is(err, provider.ErrForbidden):
		return "safe denied gateway"
	case errors.Is(err, provider.ErrUnauthorized):
		return "gateway auth to safe failed"
	case errors.Is(err, provider.ErrRateLimited):
		return "safe rate limited"
	}
	return "safe error"
}
