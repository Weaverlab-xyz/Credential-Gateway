package config

import (
	"strings"
	"testing"
)

func TestEntitleSettingsAreValidated(t *testing.T) {
	api := AdminAPIConfig{Issuer: "https://idp.example.com", Audience: "gw", JWKSURL: "https://idp.example.com/jwks"}
	mk := func(e Entitle, withAPI bool) Config {
		a := AdminConfig{Listen: "127.0.0.1:9443", Insecure: true, TokenEnv: "CCGW_ADMIN_TOKEN", Entitle: e}
		if withAPI {
			a.API = api
		}
		return Config{Admin: a}
	}
	good := Entitle{TokenEnv: "CCGW_ENTITLE_TOKEN"}
	if c := mk(good, false); c.Validate() != nil {
		t.Fatalf("a plain token setup should validate: %v", c.Validate())
	}
	cases := map[string]struct {
		e    Entitle
		api  bool
		want string
	}{
		"settings without credential": {Entitle{Roles: []string{"reader"}}, false, "no way for Entitle"},
		"token and oauth":             {Entitle{TokenEnv: "X_TOKEN", OAuth: true}, true, "not both"},
		"env and file":                {Entitle{TokenEnv: "X_TOKEN", TokenFile: "/f"}, false, "not both"},
		"token value not name":        {Entitle{TokenEnv: "s3cr3t value"}, false, "NAME"},
		"oauth without api":           {Entitle{OAuth: true}, false, "admin.api"},
		"console token reused":        {Entitle{TokenEnv: "CCGW_ADMIN_TOKEN"}, false, "console's admin token"},
		"unknown role":                {Entitle{TokenEnv: "X_TOKEN", Roles: []string{"root"}}, false, "not a console role"},
		"bad max_age":                 {Entitle{TokenEnv: "X_TOKEN", MaxAge: "soon"}, false, "max_age"},
		"tiny max_age":                {Entitle{TokenEnv: "X_TOKEN", MaxAge: "10s"}, false, "at least 1m"},
	}
	for name, tc := range cases {
		c := mk(tc.e, tc.api)
		if err := c.Validate(); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Fatalf("%s: %v should mention %q", name, err, tc.want)
		}
	}
	c := Config{Admin: AdminConfig{Entitle: good}}
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "admin.listen") {
		t.Fatalf("the adapter needs the admin listener: %v", err)
	}
}

func TestEntitleRolesDefaultToAllThree(t *testing.T) {
	var e Entitle
	for _, r := range []string{"reader", "approver", "administrator"} {
		if !e.May(r) {
			t.Fatalf("%s should be grantable by default", r)
		}
	}
	if e.May("root") {
		t.Fatal("an unknown role must never be grantable")
	}
	e.Roles = []string{"reader", "approver"}
	if e.May("administrator") {
		t.Fatal("administrator was left out")
	}
}
