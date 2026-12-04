package config

import (
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"time"
)

// Approver is an external system that holds the approval of a sensitive credential, so that approvals
// work across gateway replicas and restarts. A connector or CCP account names one with
// approval.approver. The gateway asks it for a request per caller, verified actor and target, and
// follows that request's status: nothing is kept in the gateway. See docs/approvals-servicenow.md.
type Approver struct {
	Name string `yaml:"name"`
	Type string `yaml:"type"` // servicenow
	URL  string `yaml:"url"`  // the instance, for example https://example.service-now.com

	// Authentication is referenced, never stored: the NAME of an environment variable, or a file.
	// Either a bearer token, or a user with a password.
	TokenEnv     string `yaml:"token_env,omitempty"`
	TokenFile    string `yaml:"token_file,omitempty"`
	User         string `yaml:"user,omitempty"`
	PasswordEnv  string `yaml:"password_env,omitempty"`
	PasswordFile string `yaml:"password_file,omitempty"`
	CAFile       string `yaml:"ca_file,omitempty"`

	// servicenow: where the request is recorded and how its decision is read.
	Table         string            `yaml:"table,omitempty"`          // required, for example change_request
	ApprovalField string            `yaml:"approval_field,omitempty"` // default approval
	ApprovedValue string            `yaml:"approved_value,omitempty"` // default approved
	RejectedValue string            `yaml:"rejected_value,omitempty"` // default rejected
	DenyCooloff   string            `yaml:"deny_cooloff,omitempty"`   // how long a rejection stands before a new request may be opened (default 15m)
	Fields        map[string]string `yaml:"fields,omitempty"`         // extra fields set on each new record, for example assignment_group
}

var serviceNowName = regexp.MustCompile(`^[A-Za-z0-9_]{1,80}$`)

func (a Approver) validate() error {
	where := "approver " + a.Name
	if a.Name == "" {
		return fmt.Errorf("every approver needs a name")
	}
	if a.Type != "servicenow" {
		return fmt.Errorf("%s: type must be servicenow", where)
	}
	u, err := url.Parse(a.URL)
	if err != nil || u.Host == "" || !httpsOrLoopback(u) {
		return fmt.Errorf("%s: url must be https (http only for localhost): the gateway sends credentials to it", where)
	}
	if u.User != nil {
		return fmt.Errorf("%s: url must not carry credentials: use token_env/token_file or user with password_env/password_file", where)
	}
	if strings.Trim(u.Path, "/") != "" || u.RawQuery != "" {
		return fmt.Errorf("%s: url is the instance address only, for example https://example.service-now.com", where)
	}
	bearer := a.TokenEnv != "" || a.TokenFile != ""
	basic := a.User != "" || a.PasswordEnv != "" || a.PasswordFile != ""
	switch {
	case bearer && basic:
		return fmt.Errorf("%s: use a token or a user with a password, not both", where)
	case !bearer && !basic:
		return fmt.Errorf("%s: set token_env/token_file, or user with password_env/password_file", where)
	case a.TokenEnv != "" && a.TokenFile != "":
		return fmt.Errorf("%s: use token_env or token_file, not both", where)
	case a.TokenEnv != "" && !envName.MatchString(a.TokenEnv):
		return fmt.Errorf("%s: token_env must be the NAME of an environment variable, never the token itself", where)
	case basic && (a.User == "" || (a.PasswordEnv == "") == (a.PasswordFile == "")):
		return fmt.Errorf("%s: user needs exactly one of password_env or password_file", where)
	case a.PasswordEnv != "" && !envName.MatchString(a.PasswordEnv):
		return fmt.Errorf("%s: password_env must be the NAME of an environment variable, never the password itself", where)
	}
	if !serviceNowName.MatchString(a.Table) {
		return fmt.Errorf("%s: table is required and is a ServiceNow table name such as change_request", where)
	}
	for _, f := range []string{a.ApprovalField} {
		if f != "" && !serviceNowName.MatchString(f) {
			return fmt.Errorf("%s: approval_field %q is not a field name", where, f)
		}
	}
	for k, v := range a.Fields {
		if !serviceNowName.MatchString(k) || len(v) > 256 || strings.ContainsAny(v, "\r\n\x00") {
			return fmt.Errorf("%s: fields.%s is not a valid field name or value", where, k)
		}
		switch k {
		case "correlation_id", "short_description", "description", a.approvalField():
			return fmt.Errorf("%s: fields.%s is set by the gateway", where, k)
		}
	}
	if d, set, err := ParseCacheDuration(a.DenyCooloff); err != nil {
		return fmt.Errorf("%s: deny_cooloff: %w", where, err)
	} else if set && (d < 0 || d > 24*time.Hour) {
		return fmt.Errorf("%s: deny_cooloff must be between 0 and 24h", where)
	}
	return nil
}

func (a Approver) approvalField() string {
	if a.ApprovalField == "" {
		return "approval"
	}
	return a.ApprovalField
}

// ApproverByName returns the named approver, or nil.
func (c *Config) ApproverByName(name string) *Approver {
	for i := range c.Approvers {
		if c.Approvers[i].Name == name {
			return &c.Approvers[i]
		}
	}
	return nil
}
