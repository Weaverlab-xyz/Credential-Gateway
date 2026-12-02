package e2e

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/Weaverlab-xyz/Credential-Gateway/internal/approval"
	"github.com/Weaverlab-xyz/Credential-Gateway/internal/ccp"
	"github.com/Weaverlab-xyz/Credential-Gateway/internal/config"
)

func TestProxyConnectorWaitsForAnApprover(t *testing.T) {
	r := newTunnelRigWith(t, anyone, "key.yaml", `name: key
match: {host: HOST, path_prefix: /key}
provider: wlc
ref: {path: prod/token}
inject: {type: header, header: X-Api-Key}
callers: [app]
approval: {required: true, grant_ttl: 10m}
`)
	resp := proxyDo(t, r, "GET", "/key/x", map[string]string{"X-Request-Id": "r1"})
	resp.Body.Close()
	id := resp.Header.Get("X-Approval-Request")
	if resp.StatusCode != http.StatusForbidden || id == "" || resp.Header.Get("Retry-After") == "" {
		t.Fatalf("an unapproved request must be refused with a request id and Retry-After: %d %v", resp.StatusCode, resp.Header)
	}
	select {
	case h := <-r.seen:
		t.Fatalf("nothing may reach the destination before approval: %v", h)
	default:
	}
	// polling must not pile up new requests
	resp = proxyDo(t, r, "GET", "/key/x", nil)
	resp.Body.Close()
	if resp.Header.Get("X-Approval-Request") != id {
		t.Fatalf("the same request is still pending: %q vs %q", resp.Header.Get("X-Approval-Request"), id)
	}
	if _, err := r.approvals.Approve(id, "alice", 0); err != nil {
		t.Fatal(err)
	}
	resp = proxyDo(t, r, "GET", "/key/x", nil)
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("after approval: %d", resp.StatusCode)
	}
	if h := <-r.seen; h.Get("X-Api-Key") == "" {
		t.Fatalf("the credential should be injected once approved: %v", h)
	}
}

func TestCCPAccountWaitsForAnApproverAndTheAuditLogNamesThem(t *testing.T) {
	rg := setup(t)
	rg.cfg.Accounts[0].Approval = config.Approval{Required: true, GrantTTL: "10m"}
	store := approval.New()
	h := &ccp.Handler{Cfg: rg.cfg, Broker: rg.br, Audit: rg.al, Approvals: store}
	srv := httptest.NewServer(h.Routes())
	defer srv.Close()
	get := func() (int, map[string]any) {
		resp, err := http.Get(srv.URL + "/AIMWebService/api/Accounts?AppID=billing&Safe=Prod&Object=db&Reason=month+end")
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var m map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&m)
		return resp.StatusCode, m
	}
	code, m := get()
	if code != 403 || m["ErrorCode"] != ccp.CodeApproval {
		t.Fatalf("first request: %d %v", code, m)
	}
	pend, _ := store.Snapshot()
	if len(pend) != 1 || pend[0].Info.Reason != "month end" || pend[0].Info.Target != "ccp:Prod/db" {
		t.Fatalf("the approver should see who asked, for what, and why: %+v", pend)
	}
	if _, err := store.Approve(pend[0].ID, "alice", 0); err != nil {
		t.Fatal(err)
	}
	if code, m := get(); code != 200 || m["Content"] == nil {
		t.Fatalf("after approval: %d %v", code, m)
	}
	b, _ := os.ReadFile(rg.log)
	for _, want := range []string{`"outcome":"approval_required"`, `"approved_by":"alice"`} {
		if !strings.Contains(string(b), want) {
			t.Fatalf("audit log missing %s:\n%s", want, b)
		}
	}
}
