package admin_test

import (
	"encoding/json"
	"net/http"
	"net/http/cookiejar"
	"os"
	"strings"
	"testing"
)

const roleRules = "    group_claim: groups\n    admin_group: gw-admins\n    approver_group: gw-approvers\n    reader_group: gw-readers\n"

// do sends a request as the signed-in console user, with the header a change needs.
func (e *ssoEnv) do(t *testing.T, method, path string) (int, map[string]any) {
	t.Helper()
	req, _ := http.NewRequest(method, e.gw.URL+path, strings.NewReader("{}"))
	req.Header.Set("X-Requested-With", "ccgw")
	req.Header.Set("Content-Type", "application/json")
	resp, err := e.client(e.jar, true).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var m map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&m)
	return resp.StatusCode, m
}

// Each group gets what its role allows and nothing more. Approving is its own duty: with an approver
// group, the people who change configuration cannot approve.
func TestConsoleRolesFollowTheGroups(t *testing.T) {
	cases := []struct {
		name                 string
		groups               []string
		read, write, approve bool
		role                 string
	}{
		{"reader", []string{"gw-readers"}, true, false, false, "reader"},
		{"approver", []string{"gw-approvers"}, true, false, true, "approver"},
		{"admin with a separate approver group", []string{"gw-admins"}, true, true, false, "administrator (cannot approve)"},
		{"admin and approver", []string{"gw-admins", "gw-approvers"}, true, true, true, "administrator"},
		{"reader and approver", []string{"gw-readers", "gw-approvers"}, true, false, true, "approver"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := setupSSO(t, roleRules)
			e.idp.claims = map[string]any{"email": "ann@example.com", "email_verified": true, "groups": tc.groups}
			if _, ok := e.signIn(t); !ok {
				t.Fatal("sign-in failed")
			}
			code, st := e.do(t, "GET", "/api/state")
			if code != 200 || st["role"] != tc.role || st["can_write"] != tc.write || st["can_approve"] != tc.approve {
				t.Fatalf("state: %d role=%v write=%v approve=%v", code, st["role"], st["can_write"], st["can_approve"])
			}
			if code, _ := e.do(t, "GET", "/api/approvals"); (code == 200) != tc.read {
				t.Fatalf("read: %d", code)
			}
			if code, _ := e.do(t, "POST", "/api/cache/clear"); (code == 200) != tc.write {
				t.Fatalf("a write (cache clear): %d, allowed=%v", code, tc.write)
			}
			code, _ = e.do(t, "POST", "/api/approvals/0123456789ab/deny")
			if tc.approve && code != 404 {
				t.Fatalf("an approver reaches the approval (not found, nothing is pending): %d", code)
			}
			if !tc.approve && code != 403 {
				t.Fatalf("this role must not approve or deny: %d", code)
			}
			if code, _ := e.do(t, "POST", "/api/callers/x/revoke"); tc.write != (code != 403) {
				t.Fatalf("revoking a caller needs write: %d", code)
			}
		})
	}
}

// A gateway that only sets admin_group behaves as before: those people can do everything.
func TestAdminGroupAloneStillMeansEverything(t *testing.T) {
	e := setupSSO(t, groupRule)
	e.idp.claims = map[string]any{"groups": []string{"gw-admins"}}
	if _, ok := e.signIn(t); !ok {
		t.Fatal("sign-in failed")
	}
	if _, st := e.do(t, "GET", "/api/state"); st["role"] != "administrator" || st["can_approve"] != true {
		t.Fatalf("%v", st)
	}
}

func TestSSOUserInNoRoleGroupIsRefused(t *testing.T) {
	e := setupSSO(t, roleRules)
	e.idp.claims = map[string]any{"groups": []string{"staff"}}
	if final, ok := e.signIn(t); ok || final.Query().Get("error") != "denied" {
		t.Fatalf("got in: %v %v", final, ok)
	}
}

func TestSSOLoginIsAuditedWithItsRole(t *testing.T) {
	e := setupSSO(t, roleRules)
	e.idp.claims = map[string]any{"email": "ann@example.com", "email_verified": true, "groups": []string{"gw-readers"}}
	if _, ok := e.signIn(t); !ok {
		t.Fatal("sign-in failed")
	}
	b, _ := os.ReadFile(e.audit)
	if !strings.Contains(string(b), "sso login as reader") {
		t.Fatalf("audit should say which role signed in:\n%s", b)
	}
}

func TestSessionTTLSetsTheCookieLife(t *testing.T) {
	e := setupSSO(t, roleRules+"    session_ttl: 30m\n")
	e.idp.claims = map[string]any{"groups": []string{"gw-readers"}}
	jar, _ := cookiejar.New(nil)
	cb := e.steps(t, jar)
	resp, _ := e.client(jar, false).Get(cb)
	resp.Body.Close()
	for _, c := range resp.Cookies() {
		if c.Name == "ccgw_session" {
			if c.MaxAge != 1800 {
				t.Fatalf("session lasts %ds, want 1800", c.MaxAge)
			}
			return
		}
	}
	t.Fatal("no session cookie")
}

// The break-glass token is for emergencies: full access, plainly labelled, and a short session.
func TestBreakGlassTokenIsLabelledAndShort(t *testing.T) {
	e := setup(t)
	req, _ := http.NewRequest("POST", e.srv.URL+"/api/login", strings.NewReader(`{"token":"letmein"}`))
	req.Header.Set("X-Requested-With", "ccgw")
	resp, err := e.client.Do(req)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("login: %v %v", err, resp)
	}
	resp.Body.Close()
	max := 0
	for _, c := range resp.Cookies() {
		if c.Name == "ccgw_session" {
			max = c.MaxAge
		}
	}
	if max != 3600 {
		t.Fatalf("break-glass session lasts %ds, want 3600", max)
	}
	code, st := e.do("GET", "/api/state", nil, false)
	if code != 200 || st["me"] != "admin-token (break-glass)" || st["role"] != "administrator" || st["can_approve"] != true || st["can_write"] != true {
		t.Fatalf("%d %v", code, st)
	}
}
