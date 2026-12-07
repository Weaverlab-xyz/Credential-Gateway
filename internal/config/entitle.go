package config

import (
	"fmt"
	"time"
)

// Entitle lets an access manager, BeyondTrust Entitle for example, grant and revoke console roles through
// the gateway's remote-adapter API (served on the admin listener under /entitle/v1/). The assignments are
// kept in a file beside the config. See docs/entitle.md.
type Entitle struct {
	// How Entitle proves itself: a bearer token by reference (never stored), or an OAuth access token
	// with the roles scope, verified like management API tokens (needs admin.api).
	TokenEnv  string `yaml:"token_env,omitempty"`
	TokenFile string `yaml:"token_file,omitempty"`
	OAuth     bool   `yaml:"oauth,omitempty"`

	AssignmentsFile string   `yaml:"assignments_file,omitempty"` // default console-roles.json, beside the config
	Roles           []string `yaml:"roles,omitempty"`            // roles Entitle may grant; default all three
	MaxAge          string   `yaml:"max_age,omitempty"`          // backstop: an assignment stops counting after this
}

// Enabled reports whether the adapter is served.
func (e Entitle) Enabled() bool { return e.TokenEnv != "" || e.TokenFile != "" || e.OAuth }

// File is the assignments file, with its default.
func (e Entitle) File() string {
	if e.AssignmentsFile != "" {
		return e.AssignmentsFile
	}
	return "console-roles.json"
}

// MaxAgeDuration is the age limit (0 = none).
func (e Entitle) MaxAgeDuration() time.Duration {
	d, set, err := ParseCacheDuration(e.MaxAge)
	if err != nil || !set {
		return 0
	}
	return d
}

// May reports whether Entitle may grant a role.
func (e Entitle) May(role string) bool {
	if len(e.Roles) == 0 {
		return role == "reader" || role == "approver" || role == "administrator"
	}
	for _, r := range e.Roles {
		if r == role {
			return true
		}
	}
	return false
}

func (e Entitle) validate(a AdminConfig) error {
	if !e.Enabled() {
		if e.AssignmentsFile != "" || len(e.Roles) > 0 || e.MaxAge != "" {
			return fmt.Errorf("admin.entitle has settings but no way for Entitle to authenticate: set token_env, token_file or oauth")
		}
		return nil
	}
	if a.Listen == "" {
		return fmt.Errorf("admin.entitle needs admin.listen: the adapter is served by the admin listener")
	}
	bearer := e.TokenEnv != "" || e.TokenFile != ""
	switch {
	case bearer && e.OAuth:
		return fmt.Errorf("admin.entitle: use a token or oauth, not both")
	case e.TokenEnv != "" && e.TokenFile != "":
		return fmt.Errorf("admin.entitle: use token_env or token_file, not both")
	case e.TokenEnv != "" && !envName.MatchString(e.TokenEnv):
		return fmt.Errorf("admin.entitle.token_env must be the NAME of an environment variable, never the token itself")
	case e.OAuth && !a.API.Enabled():
		return fmt.Errorf("admin.entitle.oauth needs admin.api: access tokens are verified the way management API tokens are")
	case (e.TokenEnv != "" && e.TokenEnv == a.TokenEnv) || (e.TokenFile != "" && e.TokenFile == a.TokenFile):
		return fmt.Errorf("admin.entitle must not use the console's admin token: whoever holds it could make anyone an administrator")
	}
	for _, r := range e.Roles {
		if r != "reader" && r != "approver" && r != "administrator" {
			return fmt.Errorf("admin.entitle.roles: %q is not a console role (reader, approver, administrator)", r)
		}
	}
	if d, set, err := ParseCacheDuration(e.MaxAge); err != nil {
		return fmt.Errorf("admin.entitle.max_age: %w", err)
	} else if set && d < time.Minute {
		return fmt.Errorf("admin.entitle.max_age must be at least 1m")
	}
	return nil
}
