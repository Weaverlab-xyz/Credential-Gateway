package admin_test

import (
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const entitleToken = "entitle-secret-0123456789"

// entitleEnv is a console with SSO and the Entitle adapter, so a grant can be tried end to end.
func entitleEnv(t *testing.T, extra string) *ssoEnv {
	t.Helper()
	t.Setenv("GW_ENTITLE_TOKEN", entitleToken)
	file := filepath.ToSlash(filepath.Join(t.TempDir(), "console-roles.json"))
	return setupSSOWith(t, roleRules, "  entitle:\n    token_env: GW_ENTITLE_TOKEN\n    assignments_file: "+file+"\n"+extra)
}

// adapter calls the Entitle adapter with a bearer token (none when tok is empty).
func (e *ssoEnv) adapter(t *testing.T, method, path, tok string, body any) (int, map[string]any) {
	t.Helper()
	var rdr io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rdr = strings.NewReader(string(b))
	}
	req, _ := http.NewRequest(method, e.gw.URL+"/entitle/v1/"+path, rdr)
	if tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	resp, err := http.DefaultClient.Do(req) // no console cookies
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var m map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&m)
	return resp.StatusCode, m
}

func access(actor, role string) map[string]any {
	return map[string]any{"asset": map[string]any{"identifier": "credential-gateway-console"}, "actor_identifier": actor, "role_code": role}
}

func (e *ssoEnv) signInAs(t *testing.T, email string, groups ...string) bool {
	t.Helper()
	e.idp.claims = map[string]any{"email": email, "email_verified": true, "groups": groups}
	_, ok := e.signIn(t)
	return ok
}

func TestAdapterNeedsItsOwnCredential(t *testing.T) {
	e := entitleEnv(t, "")
	for name, tok := range map[string]string{"none": "", "wrong": "nope", "the console's admin token": "letmein"} {
		if code, _ := e.adapter(t, "GET", "assets", tok, nil); code != 401 {
			t.Fatalf("%s: %d, want 401", name, code)
		}
	}
	if code, _ := e.adapter(t, "GET", "assets", entitleToken, nil); code != 200 {
		t.Fatalf("the right token: %d", code)
	}
	// repeated failures lock the address out, like console sign-in
	for i := 0; i < 5; i++ {
		e.adapter(t, "GET", "assets", "wrong", nil)
	}
	if code, _ := e.adapter(t, "GET", "assets", entitleToken, nil); code != 429 {
		t.Fatalf("after repeated failures: %d, want 429", code)
	}
}

func TestAdapterIsOffUnlessConfigured(t *testing.T) {
	e := setupSSO(t, roleRules)
	if code, _ := e.adapter(t, "GET", "assets", entitleToken, nil); code != 404 {
		t.Fatalf("an unconfigured adapter must not exist: %d", code)
	}
}

func TestAdapterDescribesTheConsoleAndItsRoles(t *testing.T) {
	e := entitleEnv(t, "")
	code, m := e.adapter(t, "GET", "assets", entitleToken, nil)
	assets, _ := m["data"].(map[string]any)["assets"].([]any)
	if code != 200 || len(assets) != 1 {
		t.Fatalf("%d %v", code, m)
	}
	a := assets[0].(map[string]any)
	opts, _ := a["role_options"].([]any)
	if a["identifier"] != "credential-gateway-console" || a["multirole"] != true || len(opts) != 3 {
		t.Fatalf("%v", a)
	}
	codes := ""
	for _, o := range opts {
		om := o.(map[string]any)
		codes += om["code"].(string) + ","
		if om["available"] != true {
			t.Fatalf("every role is available by default: %v", om)
		}
	}
	if codes != "reader,approver,administrator," {
		t.Fatalf("roles %s", codes)
	}
}

func TestAGrantLetsSomeoneInAndARevokeEndsTheirSession(t *testing.T) {
	e := entitleEnv(t, "")
	if e.signInAs(t, "ann@example.com", "staff") {
		t.Fatal("before the grant, Ann is in no group and must be refused")
	}
	if code, _ := e.adapter(t, "POST", "give_access", entitleToken, access("Ann@Example.com", "approver")); code != 200 {
		t.Fatalf("grant: %d", code)
	}
	if !e.signInAs(t, "ann@example.com", "staff") {
		t.Fatal("after the grant Ann can sign in")
	}
	if _, st := e.do(t, "GET", "/api/state"); st["role"] != "approver" || st["can_write"] != false || st["can_approve"] != true {
		t.Fatalf("an approver, nothing more: %v", st)
	}
	if code, _ := e.adapter(t, "POST", "revoke_access", entitleToken, access("ann@example.com", "approver")); code != 200 {
		t.Fatalf("revoke: %d", code)
	}
	if code, _ := e.do(t, "GET", "/api/state"); code != 401 {
		t.Fatalf("a revoked role must end the live session at once: %d", code)
	}
	if e.signInAs(t, "ann@example.com", "staff") {
		t.Fatal("after the revoke Ann is refused again")
	}
	b, _ := os.ReadFile(e.audit)
	for _, want := range []string{"entitle: granted approver to Ann@Example.com", "entitle: revoked approver from ann@example.com", "ended 1 console session"} {
		if !strings.Contains(string(b), want) {
			t.Fatalf("audit missing %q:\n%s", want, b)
		}
	}
}

func TestAnAssignmentAddsToGroupRoles(t *testing.T) {
	e := entitleEnv(t, "")
	e.adapter(t, "POST", "give_access", entitleToken, access("ann@example.com", "approver"))
	if !e.signInAs(t, "ann@example.com", "gw-readers") {
		t.Fatal("sign-in")
	}
	if _, st := e.do(t, "GET", "/api/state"); st["role"] != "approver" {
		t.Fatalf("reader by group and approver by assignment: %v", st["role"])
	}
	if code, _ := e.adapter(t, "POST", "revoke_access", entitleToken, access("ann@example.com", "approver")); code != 200 {
		t.Fatal("revoke")
	}
	if !e.signInAs(t, "ann@example.com", "gw-readers") {
		t.Fatal("the group role stays")
	}
	if _, st := e.do(t, "GET", "/api/state"); st["role"] != "reader" {
		t.Fatalf("back to the group's role: %v", st["role"])
	}
}

func TestAnAssignedAdministratorFollowsTheApproverSplit(t *testing.T) {
	e := entitleEnv(t, "") // roleRules sets approver_group: approving is a separate duty
	e.adapter(t, "POST", "give_access", entitleToken, access("ann@example.com", "administrator"))
	if !e.signInAs(t, "ann@example.com") {
		t.Fatal("sign-in")
	}
	if _, st := e.do(t, "GET", "/api/state"); st["can_write"] != true || st["can_approve"] != false {
		t.Fatalf("an assigned administrator must not approve when an approver group exists: %v", st)
	}
}

func TestAUnverifiedEmailGetsNothingFromAnAssignment(t *testing.T) {
	e := entitleEnv(t, "")
	e.adapter(t, "POST", "give_access", entitleToken, access("ann@example.com", "administrator"))
	e.idp.claims = map[string]any{"sub": "u-9", "email": "ann@example.com", "email_verified": false}
	if _, ok := e.signIn(t); ok {
		t.Fatal("an email the identity provider does not vouch for must not unlock an assignment")
	}
}

func TestAssignmentsByIdentityProviderSubject(t *testing.T) {
	e := entitleEnv(t, "")
	e.adapter(t, "POST", "give_access", entitleToken, access("user-1", "reader"))
	e.idp.claims = map[string]any{"email_verified": false}
	if _, ok := e.signIn(t); !ok {
		t.Fatal("a person assigned by subject signs in without an email")
	}
}

func TestOnlyTheConfiguredRolesCanBeGranted(t *testing.T) {
	e := entitleEnv(t, "    roles: [reader, approver]\n")
	if code, _ := e.adapter(t, "POST", "give_access", entitleToken, access("ann@example.com", "administrator")); code != 400 {
		t.Fatalf("administrator is not Entitle's to grant here: %d", code)
	}
	if code, _ := e.adapter(t, "POST", "give_access", entitleToken, access("ann@example.com", "reader")); code != 200 {
		t.Fatalf("reader: %d", code)
	}
	_, m := e.adapter(t, "GET", "assets", entitleToken, nil)
	opts := m["data"].(map[string]any)["assets"].([]any)[0].(map[string]any)["role_options"].([]any)
	for _, o := range opts {
		om := o.(map[string]any)
		if (om["code"] == "administrator") == (om["available"] == true) {
			t.Fatalf("availability must follow the setting: %v", om)
		}
	}
}

func TestBadRequestsAreRefusedClearly(t *testing.T) {
	e := entitleEnv(t, "")
	for name, body := range map[string]map[string]any{
		"unknown asset": {"asset": map[string]any{"identifier": "other"}, "actor_identifier": "a@example.com", "role_code": "reader"},
		"unknown role":  access("a@example.com", "root"),
		"empty actor":   access("", "reader"),
		"control chars": access("a\u0000@example.com", "reader"),
		"huge actor":    access(strings.Repeat("x", 400), "reader"),
	} {
		if code, _ := e.adapter(t, "POST", "give_access", entitleToken, body); code != 400 {
			t.Fatalf("%s: %d, want 400", name, code)
		}
	}
	if code, _ := e.adapter(t, "POST", "give_access", entitleToken, "not an object"); code != 400 {
		t.Fatalf("a body that is not an object: %d", code)
	}
}

func TestGiveAndRevokeAreIdempotentAndListed(t *testing.T) {
	e := entitleEnv(t, "")
	for i := 0; i < 2; i++ {
		if code, _ := e.adapter(t, "POST", "give_access", entitleToken, access("ann@example.com", "reader")); code != 200 {
			t.Fatalf("grant #%d: %d", i, code)
		}
	}
	_, m := e.adapter(t, "GET", "permissions", entitleToken, nil)
	d := m["data"].(map[string]any)
	perms := d["actors_permissions"].(map[string]any)["credential-gateway-console"].([]any)
	if len(perms) != 1 || perms[0].(map[string]any)["actor_id"] != "ann@example.com" || perms[0].(map[string]any)["role_code"] != "reader" {
		t.Fatalf("%v", d)
	}
	if _, ok := d["actor_permissions"]; !ok {
		t.Fatal("the singular spelling is sent as well")
	}
	if _, one := e.adapter(t, "GET", "permissions/credential-gateway-console", entitleToken, nil); one["data"].(map[string]any)["actors_permissions"] == nil {
		t.Fatalf("per-asset listing: %v", one)
	}
	if code, _ := e.adapter(t, "GET", "permissions/other", entitleToken, nil); code != 400 {
		t.Fatalf("an unknown asset: %d", code)
	}
	for i := 0; i < 2; i++ {
		if code, _ := e.adapter(t, "POST", "revoke_access", entitleToken, access("ann@example.com", "reader")); code != 200 {
			t.Fatalf("revoke #%d: %d", i, code)
		}
	}
}

func TestActorsAreListedAfterTheySignIn(t *testing.T) {
	e := entitleEnv(t, "")
	if !e.signInAs(t, "ann@example.com", "gw-readers") {
		t.Fatal("sign-in")
	}
	_, m := e.adapter(t, "GET", "actors", entitleToken, nil)
	actors := m["data"].(map[string]any)["actors"].([]any)
	if len(actors) != 1 {
		t.Fatalf("%v", actors)
	}
	a := actors[0].(map[string]any)
	if a["identifier"] != "ann@example.com" || a["email"] != "ann@example.com" || a["type"] != "user" || a["last_used"] == nil {
		t.Fatalf("%v", a)
	}
}

func TestCreateAndDeleteAnActor(t *testing.T) {
	e := entitleEnv(t, "")
	code, m := e.adapter(t, "POST", "create_actor", entitleToken, map[string]any{
		"asset":             map[string]any{"identifier": "credential-gateway-console"},
		"provisioning_data": map[string]any{"email": "New@Example.com", "first_name": "New", "last_name": "Person"}})
	actor := m["data"].(map[string]any)["actor"].(map[string]any)
	if code != 200 || actor["identifier"] != "new@example.com" || actor["name"] != "New Person" {
		t.Fatalf("%d %v", code, m)
	}
	if code, _ := e.adapter(t, "POST", "create_actor", entitleToken, map[string]any{
		"asset": map[string]any{"identifier": "credential-gateway-console"}, "provisioning_data": map[string]any{}}); code != 400 {
		t.Fatalf("an actor needs an email: %d", code)
	}
	e.adapter(t, "POST", "give_access", entitleToken, access("new@example.com", "reader"))
	if !e.signInAs(t, "new@example.com") {
		t.Fatal("sign-in")
	}
	body := map[string]any{"asset": map[string]any{"identifier": "credential-gateway-console"}, "actor_identifier": "new@example.com"}
	if code, _ := e.adapter(t, "POST", "delete_actor", entitleToken, body); code != 200 {
		t.Fatalf("delete: %d", code)
	}
	if code, _ := e.do(t, "GET", "/api/state"); code != 401 {
		t.Fatalf("deleting a person ends their session: %d", code)
	}
	_, ml := e.adapter(t, "GET", "actors", entitleToken, nil)
	if n := len(ml["data"].(map[string]any)["actors"].([]any)); n != 0 {
		t.Fatalf("the person must be gone: %d", n)
	}
}

func TestCheckConfigSaysWhetherAssignmentsCanBeStored(t *testing.T) {
	e := entitleEnv(t, "")
	if code, m := e.adapter(t, "POST", "check_config", entitleToken, map[string]any{"config": map[string]any{}}); code != 200 || m["data"].(map[string]any)["valid"] != true {
		t.Fatalf("%d %v", code, m)
	}
	t.Setenv("GW_ENTITLE_TOKEN", entitleToken)
	bad := setupSSOWith(t, roleRules, "  entitle:\n    token_env: GW_ENTITLE_TOKEN\n    assignments_file: "+filepath.ToSlash(filepath.Join(t.TempDir(), "missing-dir", "roles.json"))+"\n")
	code, m := bad.adapter(t, "POST", "check_config", entitleToken, map[string]any{"config": map[string]any{}})
	d := m["data"].(map[string]any)
	if code != 400 || d["valid"] != false || d["reason"] == "" {
		t.Fatalf("an unwritable location must be reported: %d %v", code, m)
	}
	code, m = bad.adapter(t, "POST", "give_access", entitleToken, access("a@example.com", "reader"))
	if code != 500 {
		t.Fatalf("a grant that cannot be stored must fail: %d", code)
	}
	if raw, _ := json.Marshal(m); strings.Contains(string(raw), "missing-dir") {
		t.Fatalf("the failure must not tell Entitle where the file is: %s", raw)
	}
}

func TestAdapterAcceptsAnOAuthTokenWithTheRolesScopeOnly(t *testing.T) {
	as := newAuthServer(t)
	file := filepath.ToSlash(filepath.Join(t.TempDir(), "console-roles.json"))
	e := setupWith(t, "  api:\n    issuer: "+as.srv.URL+"\n    audience: "+apiAudience+"\n  entitle:\n    oauth: true\n    assignments_file: "+file+"\n")

	roles := as.token(t, map[string]any{"scope": "ccgateway.roles"})
	if code, _, _ := call(t, e, "GET", "/entitle/v1/assets", roles, nil); code != 200 {
		t.Fatalf("a token with the roles scope: %d", code)
	}
	if code, _, _ := call(t, e, "POST", "/entitle/v1/give_access", roles, access("someone@example.com", "reader")); code != 200 {
		t.Fatalf("grant with the roles scope: %d", code)
	}
	for name, scope := range map[string]string{"read": "ccgateway.read", "write": "ccgateway.write", "approve": "ccgateway.approve"} {
		tk := as.token(t, map[string]any{"scope": scope})
		if code, _, _ := call(t, e, "GET", "/entitle/v1/assets", tk, nil); code != 401 {
			t.Fatalf("%s scope must not reach the adapter: %d", name, code)
		}
	}
	// and the roles scope opens nothing else
	if code, _, _ := call(t, e, "GET", "/api/state", roles, nil); code != 403 {
		t.Fatalf("the roles scope must not read the console: %d", code)
	}
}

// A subject that looks like an email address but has capitals: assignments are kept lower-cased, so the
// session must be found by the same form when the role is revoked.
func TestARevokeEndsTheSessionOfASubjectWithCapitalsAndAnAtSign(t *testing.T) {
	e := entitleEnv(t, "")
	e.adapter(t, "POST", "give_access", entitleToken, access("Ann@Corp", "reader"))
	e.idp.claims = map[string]any{"sub": "Ann@Corp", "groups": []string{"staff"}}
	if _, ok := e.signIn(t); !ok {
		t.Fatal("a person assigned by subject can sign in")
	}
	if code, _ := e.adapter(t, "POST", "revoke_access", entitleToken, access("Ann@Corp", "reader")); code != 200 {
		t.Fatalf("revoke: %d", code)
	}
	if code, _ := e.do(t, "GET", "/api/state"); code != 401 {
		t.Fatalf("the revoke must end the live session: %d", code)
	}
}

// Failed adapter calls must not lock the console's break-glass sign-in out for the same address.
func TestBadAdapterCallsDoNotLockOutBreakGlassSignIn(t *testing.T) {
	e := entitleEnv(t, "")
	for i := 0; i < 6; i++ {
		e.adapter(t, "GET", "assets", "wrong", nil)
	}
	if code, _ := e.adapter(t, "GET", "assets", entitleToken, nil); code != 429 {
		t.Fatalf("the adapter itself is locked: %d", code)
	}
	req, _ := http.NewRequest("POST", e.gw.URL+"/api/login", strings.NewReader(`{"token":"letmein"}`))
	req.Header.Set("X-Requested-With", "ccgw")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("break-glass sign-in must still work: %d", resp.StatusCode)
	}
}

// Entitle matches people by email: someone assigned by a bare subject works at sign-in, but is not listed
// as an actor, so it is not listed with permissions either.
func TestPermissionsListOnlyThePeopleActorsListsToo(t *testing.T) {
	e := entitleEnv(t, "")
	e.adapter(t, "POST", "give_access", entitleToken, access("abc123", "reader"))
	e.adapter(t, "POST", "give_access", entitleToken, access("ann@example.com", "reader"))
	_, m := e.adapter(t, "GET", "permissions", entitleToken, nil)
	list := m["data"].(map[string]any)["actors_permissions"].(map[string]any)["credential-gateway-console"].([]any)
	if len(list) != 1 || list[0].(map[string]any)["actor_id"] != "ann@example.com" {
		t.Fatalf("%v", list)
	}
}

// An unverified email is not an identifier: a subject that merely contains its text must not get it listed.
func TestAnUnverifiedEmailIsNotRecordedAsAnActor(t *testing.T) {
	e := entitleEnv(t, "")
	e.adapter(t, "POST", "give_access", entitleToken, access("xann@example.com", "reader"))
	e.idp.claims = map[string]any{"sub": "xann@example.com", "email": "ann@example.com", "email_verified": false, "groups": []string{"staff"}}
	if _, ok := e.signIn(t); !ok {
		t.Fatal("the subject was assigned a role")
	}
	_, m := e.adapter(t, "GET", "actors", entitleToken, nil)
	if actors := m["data"].(map[string]any)["actors"].([]any); len(actors) != 1 || actors[0].(map[string]any)["identifier"] == "ann@example.com" {
		t.Fatalf("the unverified email must not be recorded: %v", actors)
	}
}
