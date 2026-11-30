// Package secretssafe implements the Secrets Safe provider (credential, text
// and other secrets stored in Password Safe's Secrets Safe folders).
package secretssafe

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"

	"github.com/beyondtrust-se/ccgateway/internal/provider"
	"github.com/beyondtrust-se/ccgateway/internal/provider/beyondinsight"
)

const Type = "secretssafe"

func init() { provider.Register(Type, New) }

type Provider struct {
	name string
	c    *beyondinsight.Client
}

func New(name string, cfg map[string]any) (provider.Provider, error) {
	c, err := beyondinsight.NewClient(name, cfg)
	if err != nil {
		return nil, err
	}
	return &Provider{name: name, c: c}, nil
}

func (p *Provider) Name() string { return p.name }
func (p *Provider) Type() string { return Type }

// Get ref keys: title (required), path (folder path, optional, "/" separated).
// Field names are lower-cased from the vault response (username, password, text...).
func (p *Provider) Get(ctx context.Context, ref provider.Ref) (*provider.Secret, error) {
	title := ref["title"]
	if title == "" {
		return nil, fmt.Errorf("secretssafe ref needs title")
	}
	// Request API 3.2+ so SecretValueModifiedOn is returned.
	q := "/Secrets-Safe/Secrets?version=3.2&title=" + url.QueryEscape(title)
	if path := ref["path"]; path != "" {
		q += "&path=" + url.QueryEscape(path)
	}
	st, body, err := p.c.Do(ctx, "GET", q, nil)
	if err != nil {
		return nil, err
	}
	if err := beyondinsight.MapStatus("secret lookup", st); err != nil {
		return nil, err
	}
	var list []map[string]any
	if err := json.Unmarshal(body, &list); err != nil {
		return nil, fmt.Errorf("secretssafe decode list: %w", err)
	}
	// Title filter may be a prefix/contains match; require an exact title (and path if given).
	var id string
	for _, s := range list {
		t, _ := s["Title"].(string)
		fp, _ := s["FolderPath"].(string)
		if t == title && (ref["path"] == "" || strings.Trim(fp, "/") == strings.Trim(ref["path"], "/")) {
			id, _ = s["Id"].(string)
			break
		}
	}
	if id == "" {
		return nil, fmt.Errorf("%w: %s", provider.ErrNotFound, title)
	}

	st, body, err = p.c.Do(ctx, "GET", "/Secrets-Safe/Secrets/"+url.PathEscape(id)+"?version=3.2", nil)
	if err != nil {
		return nil, err
	}
	if err := beyondinsight.MapStatus("get secret", st); err != nil {
		return nil, err
	}
	var obj map[string]any
	if err := json.Unmarshal(body, &obj); err != nil {
		return nil, fmt.Errorf("secretssafe decode secret: %w", err)
	}
	fields := map[string]string{}
	for k, v := range obj {
		if s, ok := v.(string); ok {
			fields[strings.ToLower(k)] = s
		}
	}
	// SecretValueModifiedOn (API v3.2+) changes only when the value changes;
	// fall back to ModifiedOn for older servers.
	marker := fields["secretvaluemodifiedon"]
	if marker == "" {
		marker = fields["modifiedon"]
	}
	return &provider.Secret{Fields: fields, ChangeMarker: marker, Release: provider.NopRelease}, nil
}

func (p *Provider) Ping(ctx context.Context) error { return p.c.Ping(ctx) }
