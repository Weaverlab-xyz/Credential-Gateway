package admin

import (
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"time"

	"github.com/Weaverlab-xyz/Credential-Gateway/internal/approval"
	"github.com/Weaverlab-xyz/Credential-Gateway/internal/audit"
)

var approvalID = regexp.MustCompile(`^[0-9a-f]{12}$`)

// approvalsList shows what is waiting for a decision and which approvals are in force.
func (s *Server) approvalsList(w http.ResponseWriter, _ *http.Request) {
	p, g := approval.Shared.Snapshot()
	if p == nil {
		p = []approval.Pending{}
	}
	if g == nil {
		g = []approval.Grant{}
	}
	jsonOut(w, 200, map[string]any{"pending": p, "grants": g})
}

// revokeCaller takes back what a caller may have been handed: its secrets are dropped from the cache
// and their leases revoked. The same happens automatically when a caller is disabled or expires.
func (s *Server) revokeCaller(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if s.App.State().Cfg.CallerByName(name) == nil {
		jerr(w, 404, "no such caller")
		return
	}
	n := s.App.RevokeCaller(name, "revoked from the console by "+s.who(r))
	jsonOut(w, 200, map[string]any{"caller": name, "secrets_revoked": n})
}

func (s *Server) logApproval(r *http.Request, outcome string, info approval.Info, detail string) {
	s.App.Audit.Log(audit.Event{Kind: "approval", Outcome: outcome, Caller: info.Caller,
		Actor: actorFor(info), Ref: map[string]string{"target": info.Target, "by": s.who(r)}, Detail: detail})
}

func actorFor(i approval.Info) *audit.Actor {
	if i.Subject == "" {
		return nil
	}
	return &audit.Actor{Subject: i.Subject}
}

func (s *Server) approve(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !approvalID.MatchString(id) {
		jerr(w, 400, "bad request id")
		return
	}
	var in struct {
		Minutes int `json:"minutes"`
	}
	if raw := mustRead(w, r); raw == nil {
		return
	} else if len(raw) > 0 {
		if err := json.Unmarshal(raw, &in); err != nil {
			jerr(w, 400, err.Error())
			return
		}
	}
	g, err := approval.Shared.Approve(id, s.who(r), time.Duration(in.Minutes)*time.Minute)
	if err != nil {
		jerr(w, 404, "that request is not waiting any more (it may have expired or been decided)")
		return
	}
	s.logApproval(r, "approved", g.Info, fmt.Sprintf("grant %s until %s", g.ID, g.Expires.UTC().Format(time.RFC3339)))
	jsonOut(w, 200, g)
}

func (s *Server) deny(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !approvalID.MatchString(id) {
		jerr(w, 400, "bad request id")
		return
	}
	info, err := approval.Shared.Deny(id)
	if err != nil {
		jerr(w, 404, "that request is not waiting any more")
		return
	}
	s.logApproval(r, "denied", info, "request "+id)
	jsonOut(w, 200, map[string]string{"denied": id})
}

func (s *Server) revokeGrant(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !approvalID.MatchString(id) {
		jerr(w, 400, "bad grant id")
		return
	}
	info, err := approval.Shared.Revoke(id)
	if err != nil {
		jerr(w, 404, "no such grant (it may have expired)")
		return
	}
	s.logApproval(r, "revoked", info, "grant "+id)
	jsonOut(w, 200, map[string]string{"revoked": id})
}
