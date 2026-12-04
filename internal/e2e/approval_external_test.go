package e2e

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/Weaverlab-xyz/Credential-Gateway/internal/approval"
	"github.com/Weaverlab-xyz/Credential-Gateway/internal/ccp"
	"github.com/Weaverlab-xyz/Credential-Gateway/internal/config"
)

// fakeApprover answers like an external system: state "" = waiting, "approved", "rejected", "down".
type fakeApprover struct{ state atomic.Value }

func (f *fakeApprover) Decide(_ context.Context, _ approval.Info) approval.Decision {
	switch s, _ := f.state.Load().(string); s {
	case "approved":
		return approval.Decision{Allowed: true, GrantID: "CHG1", Approver: "servicenow:CHG1"}
	case "rejected":
		return approval.Decision{Denied: true, PendingID: "CHG1"}
	case "down":
		return approval.Decision{Unavailable: true, Detail: "ServiceNow: HTTP 503"}
	}
	return approval.Decision{PendingID: "CHG1"}
}

func TestCCPAccountWithAnExternalApprover(t *testing.T) {
	rg := setup(t)
	rg.cfg.Accounts[0].Approval = config.Approval{Required: true, Approver: "snow"}
	fa := &fakeApprover{}
	h := &ccp.Handler{Cfg: rg.cfg, Broker: rg.br, Audit: rg.al, Approvers: map[string]approval.Approver{"snow": fa}}
	srv := httptest.NewServer(h.Routes())
	defer srv.Close()
	get := func() (int, map[string]any, http.Header) {
		resp, err := http.Get(srv.URL + "/AIMWebService/api/Accounts?AppID=billing&Safe=Prod&Object=db&Reason=month+end")
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var m map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&m)
		return resp.StatusCode, m, resp.Header
	}

	code, m, hdr := get()
	if code != 403 || m["ErrorCode"] != ccp.CodeApproval || !strings.Contains(m["ErrorMsg"].(string), "CHG1") || hdr.Get("Retry-After") == "" {
		t.Fatalf("waiting: %d %v", code, m)
	}
	fa.state.Store("down")
	if code, m, _ := get(); code != 503 || m["ErrorCode"] != ccp.CodeUnavailable {
		t.Fatalf("an approver that cannot be reached refuses, it never allows: %d %v", code, m)
	}
	fa.state.Store("rejected")
	if code, m, _ := get(); code != 403 || !strings.Contains(m["ErrorMsg"].(string), "rejected") {
		t.Fatalf("rejected: %d %v", code, m)
	}
	fa.state.Store("approved")
	if code, m, _ := get(); code != 200 || m["Content"] == nil {
		t.Fatalf("approved: %d %v", code, m)
	}
	b, _ := os.ReadFile(rg.log)
	for _, want := range []string{`"outcome":"approval_required"`, `"detail":"request CHG1"`, `approver unavailable: ServiceNow: HTTP 503`, `"outcome":"denied"`, `"approved_by":"servicenow:CHG1"`, `"grant":"CHG1"`} {
		if !strings.Contains(string(b), want) {
			t.Fatalf("audit log missing %s:\n%s", want, b)
		}
	}
}

// An account that names an approver nobody configured is refused, not waved through.
func TestAnAccountWithAMissingApproverIsRefused(t *testing.T) {
	rg := setup(t)
	rg.cfg.Accounts[0].Approval = config.Approval{Required: true, Approver: "gone"}
	h := &ccp.Handler{Cfg: rg.cfg, Broker: rg.br, Audit: rg.al}
	srv := httptest.NewServer(h.Routes())
	defer srv.Close()
	resp, err := http.Get(srv.URL + "/AIMWebService/api/Accounts?AppID=billing&Safe=Prod&Object=db")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 503 {
		t.Fatalf("status %d, want 503", resp.StatusCode)
	}
}
