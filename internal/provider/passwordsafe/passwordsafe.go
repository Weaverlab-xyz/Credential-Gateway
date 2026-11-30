// Package passwordsafe implements the Password Safe managed-account provider.
//
// Flow: GET /ManagedAccounts -> POST /Requests -> GET /Credentials/{id}, and a
// guaranteed PUT /Requests/{id}/Checkin via Secret.Release.
package passwordsafe

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"strconv"

	"github.com/Weaverlab-xyz/Credential-Gateway/internal/provider"
	"github.com/Weaverlab-xyz/Credential-Gateway/internal/provider/beyondinsight"
)

const Type = "passwordsafe"

func init() { provider.Register(Type, New) }

type Provider struct {
	name     string
	c        *beyondinsight.Client
	duration int
	reason   string
}

// New adds config keys duration_minutes (default 5) and reason on top of the
// shared beyondinsight client options.
func New(name string, cfg map[string]any) (provider.Provider, error) {
	c, err := beyondinsight.NewClient(name, cfg)
	if err != nil {
		return nil, err
	}
	d := 5
	if v, ok := cfg["duration_minutes"].(int); ok && v > 0 {
		d = v
	}
	r := provider.Str(cfg, "reason")
	if r == "" {
		r = "Credential Gateway"
	}
	return &Provider{name: name, c: c, duration: d, reason: r}, nil
}

func (p *Provider) Name() string { return p.name }
func (p *Provider) Type() string { return Type }

type account struct {
	SystemID    int    `json:"SystemId"`
	AccountID   int    `json:"AccountId"`
	AccountName string `json:"AccountName"`
	SystemName  string `json:"SystemName"`
	DomainName  string `json:"DomainName"`
}

// Get ref keys: system (required), account (required).
func (p *Provider) Get(ctx context.Context, ref provider.Ref) (*provider.Secret, error) {
	sys, acct := ref["system"], ref["account"]
	if sys == "" || acct == "" {
		return nil, fmt.Errorf("passwordsafe ref needs system and account")
	}
	q := "/ManagedAccounts?systemName=" + url.QueryEscape(sys) + "&accountName=" + url.QueryEscape(acct)
	st, body, err := p.c.Do(ctx, "GET", q, nil)
	if err != nil {
		return nil, err
	}
	if err := beyondinsight.MapStatus("managed account lookup", st); err != nil {
		return nil, err
	}
	a, err := decodeAccount(body)
	if err != nil {
		return nil, fmt.Errorf("%w: %s/%s", provider.ErrNotFound, sys, acct)
	}

	st, body, err = p.c.Do(ctx, "POST", "/Requests", map[string]any{
		"SystemID": a.SystemID, "AccountID": a.AccountID,
		"DurationMinutes": p.duration, "Reason": p.reason, "AccessType": "View",
	})
	if err != nil {
		return nil, err
	}
	if err := beyondinsight.MapStatus("create request", st); err != nil {
		return nil, err
	}
	var reqID string
	if err := json.Unmarshal(body, &reqID); err != nil || reqID == "" {
		// some versions return a bare number
		var n json.Number
		if json.Unmarshal(body, &n) != nil || n == "" {
			return nil, fmt.Errorf("unexpected request id response")
		}
		reqID = n.String()
	}

	var released bool
	release := func(c context.Context) error {
		if released {
			return nil
		}
		released = true
		st, _, err := p.c.Do(c, "PUT", "/Requests/"+url.PathEscape(reqID)+"/Checkin", map[string]any{"Reason": "released"})
		if err != nil {
			return err
		}
		return beyondinsight.MapStatus("check-in", st)
	}

	st, body, err = p.c.Do(ctx, "GET", "/Credentials/"+url.PathEscape(reqID), nil)
	if err == nil {
		err = beyondinsight.MapStatus("get credential", st)
	}
	var pw string
	if err == nil {
		if jerr := json.Unmarshal(body, &pw); jerr != nil {
			err = fmt.Errorf("unexpected credential response")
		}
	}
	if err != nil {
		_ = release(context.WithoutCancel(ctx)) // never leave a request open
		return nil, err
	}

	host := a.SystemName
	if host == "" {
		host = sys
	}
	return &provider.Secret{
		Fields: map[string]string{
			"username": a.AccountName, "password": pw, "address": host,
			"domain": a.DomainName, "name": a.AccountName,
		},
		ChangeMarker: strconv.Itoa(a.AccountID) + ":" + reqID,
		Release:      release,
	}, nil
}

// decodeAccount accepts either a single object or an array (first element).
func decodeAccount(b []byte) (*account, error) {
	var one account
	if json.Unmarshal(b, &one) == nil && one.AccountID != 0 {
		return &one, nil
	}
	var many []account
	if json.Unmarshal(b, &many) == nil && len(many) > 0 && many[0].AccountID != 0 {
		return &many[0], nil
	}
	return nil, fmt.Errorf("no account")
}

func (p *Provider) Ping(ctx context.Context) error { return p.c.Ping(ctx) }
