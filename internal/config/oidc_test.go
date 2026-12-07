package config

import (
	"strings"
	"testing"
)

func adminCfg(oidc OIDCConfig, token bool, insecure bool) *Config {
	c := &Config{Admin: AdminConfig{Listen: "127.0.0.1:9443", CertFile: "c", KeyFile: "k", Insecure: insecure, OIDC: oidc}}
	if token {
		c.Admin.TokenEnv = "T"
	}
	return c
}

func goodOIDC() OIDCConfig {
	return OIDCConfig{Issuer: "https://login.example.com", ClientID: "gw", RedirectURL: "https://gw.example.com:9443/auth/callback",
		GroupClaim: "groups", AdminGroup: "gw-admins"}
}

func TestOIDCValidation(t *testing.T) {
	mut := func(f func(*OIDCConfig)) OIDCConfig { o := goodOIDC(); f(&o); return o }
	cases := []struct {
		name    string
		cfg     *Config
		wantErr string // empty = valid
	}{
		{"valid with group", adminCfg(goodOIDC(), false, false), ""},
		{"valid with token fallback", adminCfg(goodOIDC(), true, false), ""},
		{"token only", adminCfg(OIDCConfig{}, true, false), ""},
		{"no auth method at all", adminCfg(OIDCConfig{}, false, false), "admin.token_env"},
		{"missing client_id", adminCfg(mut(func(o *OIDCConfig) { o.ClientID = "" }), false, false), "client_id"},
		{"missing redirect", adminCfg(mut(func(o *OIDCConfig) { o.RedirectURL = "" }), false, false), "redirect_url"},
		{"no admin rule: every SSO user would be admin", adminCfg(mut(func(o *OIDCConfig) { o.AdminGroup, o.GroupClaim = "", "" }), false, false), "refusing to let every SSO user"},
		{"group without claim name", adminCfg(mut(func(o *OIDCConfig) { o.GroupClaim = "" }), false, false), "group_claim"},
		{"subject allowlist alone is enough", adminCfg(mut(func(o *OIDCConfig) { o.AdminGroup, o.GroupClaim, o.AllowedSubjects = "", "", []string{"u1"} }), false, false), ""},
		{"email allowlist alone is enough", adminCfg(mut(func(o *OIDCConfig) { o.AdminGroup, o.GroupClaim, o.AllowedEmails = "", "", []string{"a@b.c"} }), false, false), ""},
		{"http issuer rejected", adminCfg(mut(func(o *OIDCConfig) { o.Issuer = "http://login.example.com" }), false, false), "must be https"},
		{"http redirect rejected", adminCfg(mut(func(o *OIDCConfig) { o.RedirectURL = "http://gw.example.com/auth/callback" }), false, false), "must be https"},
		{"http localhost allowed for labs", adminCfg(mut(func(o *OIDCConfig) {
			o.Issuer, o.RedirectURL = "http://localhost:8080/realm", "http://127.0.0.1:9443/auth/callback"
		}), false, false), ""},
		{"http allowed with insecure_http", adminCfg(mut(func(o *OIDCConfig) { o.Issuer = "http://idp.lab.internal" }), false, true), ""},
		{"reader group alone is enough", adminCfg(mut(func(o *OIDCConfig) { o.AdminGroup, o.ReaderGroup = "", "gw-readers" }), false, false), ""},
		{"approver group alone is enough", adminCfg(mut(func(o *OIDCConfig) { o.AdminGroup, o.ApproverGroup = "", "gw-approvers" }), false, false), ""},
		{"all three groups", adminCfg(mut(func(o *OIDCConfig) { o.ApproverGroup, o.ReaderGroup = "gw-approvers", "gw-readers" }), false, false), ""},
		{"reader group needs a claim name", adminCfg(mut(func(o *OIDCConfig) { o.ReaderGroup, o.GroupClaim = "gw-readers", "" }), false, false), "group_claim"},
		{"one group cannot be two roles", adminCfg(mut(func(o *OIDCConfig) { o.ReaderGroup = "gw-admins" }), false, false), "name the same group"},
		{"session_ttl ok", adminCfg(mut(func(o *OIDCConfig) { o.SessionTTL = "30m" }), false, false), ""},
		{"session_ttl too short", adminCfg(mut(func(o *OIDCConfig) { o.SessionTTL = "1m" }), false, false), "session_ttl"},
		{"session_ttl too long", adminCfg(mut(func(o *OIDCConfig) { o.SessionTTL = "48h" }), false, false), "session_ttl"},
		{"session_ttl garbage", adminCfg(mut(func(o *OIDCConfig) { o.SessionTTL = "soon" }), false, false), "session_ttl"},
		{"garbage issuer", adminCfg(mut(func(o *OIDCConfig) { o.Issuer = "not a url" }), false, false), "valid URL"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.cfg.Validate()
			switch {
			case tc.wantErr == "" && err != nil:
				t.Fatalf("unexpected error: %v", err)
			case tc.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErr)):
				t.Fatalf("want error containing %q, got %v", tc.wantErr, err)
			}
		})
	}
}
