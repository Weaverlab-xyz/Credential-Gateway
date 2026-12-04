package config

import (
	"strings"
	"testing"
)

func TestApproverRules(t *testing.T) {
	ok := Approver{Name: "snow", Type: "servicenow", URL: "https://example.service-now.com", Table: "change_request", TokenEnv: "SN_TOKEN"}
	with := func(f func(*Approver)) Approver { a := ok; f(&a); return a }
	cases := []struct {
		name    string
		a       Approver
		wantErr string
	}{
		{"ok", ok, ""},
		{"basic auth", with(func(a *Approver) { a.TokenEnv, a.User, a.PasswordEnv = "", "gw", "SN_PW" }), ""},
		{"no type", with(func(a *Approver) { a.Type = "" }), "type must be servicenow"},
		{"http", with(func(a *Approver) { a.URL = "http://example.service-now.com" }), "must be https"},
		{"credentials in the url", with(func(a *Approver) { a.URL = "https://u:p@example.service-now.com" }), "must not carry credentials"},
		{"a path in the url", with(func(a *Approver) { a.URL = "https://example.service-now.com/api" }), "instance address only"},
		{"no credential", with(func(a *Approver) { a.TokenEnv = "" }), "set token_env"},
		{"token and password", with(func(a *Approver) { a.User, a.PasswordEnv = "gw", "SN_PW" }), "not both"},
		{"token pasted as the env name", with(func(a *Approver) { a.TokenEnv = "s3cr3t-value-0123456789abcdef" }), "NAME of an environment variable"},
		{"password pasted", with(func(a *Approver) { a.TokenEnv, a.User, a.PasswordEnv = "", "gw", "hunter2!" }), "NAME of an environment variable"},
		{"user without password", with(func(a *Approver) { a.TokenEnv, a.User = "", "gw" }), "exactly one of password_env or password_file"},
		{"no table", with(func(a *Approver) { a.Table = "" }), "table is required"},
		{"bad table", with(func(a *Approver) { a.Table = "x?y" }), "table is required"},
		{"gateway-owned field", with(func(a *Approver) { a.Fields = map[string]string{"correlation_id": "x"} }), "set by the gateway"},
		{"gateway-owned approval field", with(func(a *Approver) { a.Fields = map[string]string{"approval": "approved"} }), "set by the gateway"},
		{"extra field", with(func(a *Approver) { a.Fields = map[string]string{"assignment_group": "Approvers"} }), ""},
		{"bad cooloff", with(func(a *Approver) { a.DenyCooloff = "soon" }), "deny_cooloff"},
	}
	for _, tc := range cases {
		err := validate(Config{Approvers: []Approver{tc.a}})
		switch {
		case tc.wantErr == "" && err != nil:
			t.Fatalf("%s: unexpected error %v", tc.name, err)
		case tc.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErr)):
			t.Fatalf("%s: error %v, want it to mention %q", tc.name, err, tc.wantErr)
		}
	}
	if err := validate(Config{Approvers: []Approver{ok, ok}}); err == nil || !strings.Contains(err.Error(), "duplicate approver") {
		t.Fatalf("duplicate names: %v", err)
	}
}

func TestApprovalNamesAnApprover(t *testing.T) {
	snow := Approver{Name: "snow", Type: "servicenow", URL: "https://example.service-now.com", Table: "change_request", TokenEnv: "SN_TOKEN"}
	acct := func(ap Approval) CCPAccount {
		return CCPAccount{Safe: "S", Object: "o", Provider: "p", Approval: ap, Callers: []string{"c"}}
	}
	base := func(ap Approval, approvers ...Approver) Config {
		return Config{Approvers: approvers, Providers: []ProviderConfig{{Name: "p", Type: "workloadcreds"}},
			Callers: []Caller{{Name: "c", CIDRs: []string{"10.0.0.0/8"}}}, Accounts: []CCPAccount{acct(ap)}}
	}
	if err := validate(base(Approval{Required: true, Approver: "snow"}, snow)); err != nil {
		t.Fatalf("a named approver is fine: %v", err)
	}
	for name, tc := range map[string]struct {
		c    Config
		want string
	}{
		"unknown approver":      {base(Approval{Required: true, Approver: "nope"}, snow), "is not in approvers"},
		"approver not needed":   {base(Approval{Approver: "snow"}, snow), "only apply with approval.required"},
		"uses with an approver": {base(Approval{Required: true, Approver: "snow", Uses: 3}, snow), "not supported with an external approver"},
	} {
		if err := validate(tc.c); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Fatalf("%s: %v, want %q", name, err, tc.want)
		}
	}
}
