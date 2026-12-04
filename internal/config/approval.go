package config

import (
	"fmt"
	"time"
)

// Approval makes a connector or CCP account require a human's approval before the credential is
// handed out. The first request is refused and shown to an approver in the console; once approved,
// the caller's next requests go through for a limited time. See docs/approvals.md.
type Approval struct {
	Required bool   `yaml:"required,omitempty"`
	GrantTTL string `yaml:"grant_ttl,omitempty"` // the longest a grant may last, e.g. 15m (default), up to 24h
	Uses     int    `yaml:"uses,omitempty"`      // 0 = any number of requests within the time
	// Approver names an entry of the top-level approvers list. The approval is then held by that
	// external system (for example a ServiceNow request) instead of in this gateway's memory, so it
	// works across replicas and restarts and needs no console.
	Approver string `yaml:"approver,omitempty"`
}

// Validate checks the settings. where names the owner in the error.
func (a Approval) Validate(where string) error {
	if !a.Required {
		if a.GrantTTL != "" || a.Uses != 0 || a.Approver != "" {
			return fmt.Errorf("%s: approval.grant_ttl, uses and approver only apply with approval.required: true", where)
		}
		return nil
	}
	if a.Uses < 0 {
		return fmt.Errorf("%s: approval.uses must not be negative", where)
	}
	if a.Approver != "" && a.Uses != 0 {
		return fmt.Errorf("%s: approval.uses is not supported with an external approver (the request is approved for a time, not a number of uses)", where)
	}
	_, err := a.TTL()
	if err != nil {
		return fmt.Errorf("%s: approval.grant_ttl: %w", where, err)
	}
	return nil
}

// TTL is the longest grant, defaulting to 15 minutes.
func (a Approval) TTL() (time.Duration, error) {
	d, set, err := ParseCacheDuration(a.GrantTTL)
	if err != nil {
		return 0, err
	}
	if !set {
		return 15 * time.Minute, nil
	}
	if d <= 0 || d > 24*time.Hour {
		return 0, fmt.Errorf("must be between 1s and 24h")
	}
	return d, nil
}
