// Package secretssafe implements the Secrets Safe provider (credential, text
// and other secrets stored in Password Safe's Secrets Safe folders).
package secretssafe

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"

	"github.com/Weaverlab-xyz/Credential-Gateway/internal/provider"
	"github.com/Weaverlab-xyz/Credential-Gateway/internal/provider/beyondinsight"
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
//
// Credential secrets yield username/password; Text secrets yield text; File
// secrets yield content (raw bytes as a string), filename and filehash. Other
// safe fields are lower-cased (secrettype, title, ...). The connector and CCP
// layers fall back from password to text to content, so any type can be injected.
func (p *Provider) Get(ctx context.Context, ref provider.Ref) (*provider.Secret, error) {
	title := ref["title"]
	if title == "" {
		return nil, fmt.Errorf("secretssafe ref needs title")
	}
	// First find the exact secret and its type WITHOUT asking the safe to decrypt.
	item, err := p.find(ctx, ref, false)
	if err != nil {
		return nil, err
	}
	id, _ := item["Id"].(string)
	typ := strings.ToLower(str(item["SecretType"]))

	var fields map[string]string
	switch typ {
	case "text":
		// By-ID is documented for credentials only; Text comes from the list with
		// Decrypt=true, narrowed by exact title/path and picked by Id.
		full, err := p.find(ctx, ref, true)
		if err != nil {
			return nil, err
		}
		if fid, _ := full["Id"].(string); fid != id {
			return nil, fmt.Errorf("%w: %s", provider.ErrNotFound, title)
		}
		fields = lower(full)
		if fields["text"] == "" {
			return nil, fmt.Errorf("%w: text secret has no readable value", provider.ErrForbidden)
		}
	case "file":
		st, body, err := p.c.Do(ctx, "GET", "/Secrets-Safe/Secrets/"+url.PathEscape(id)+"/file/download", nil)
		if err != nil {
			return nil, err
		}
		if err := beyondinsight.MapStatus("download file secret", st); err != nil {
			return nil, err
		}
		if len(body) >= beyondinsight.MaxBody {
			return nil, fmt.Errorf("file secret exceeds the 5 MB safe limit")
		}
		fields = lower(item)
		fields["content"] = string(body)
	default: // credential (or unknown: by-ID is the documented credential read)
		st, body, err := p.c.Do(ctx, "GET", "/Secrets-Safe/Secrets/"+url.PathEscape(id)+"?version=3.2", nil)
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
		fields = lower(obj)
	}
	// SecretValueModifiedOn (API v3.2+) changes only when the value changes;
	// fall back to ModifiedOn for older servers.
	marker := fields["secretvaluemodifiedon"]
	if marker == "" {
		marker = fields["modifiedon"]
	}
	return &provider.Secret{Fields: fields, ChangeMarker: marker, Release: provider.NopRelease}, nil
}

// find lists secrets matching title/path and returns the one whose title (and
// folder path, if given) match exactly. decrypt=true also returns Password/Text
// for the matches, so it is only used once the exact secret is known.
func (p *Provider) find(ctx context.Context, ref provider.Ref, decrypt bool) (map[string]any, error) {
	title := ref["title"]
	// Request API 3.2+ so SecretValueModifiedOn is returned.
	q := "/Secrets-Safe/Secrets?version=3.2&title=" + url.QueryEscape(title)
	if path := ref["path"]; path != "" {
		q += "&path=" + url.QueryEscape(path)
	}
	if decrypt {
		q += "&decrypt=true"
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
	// The title filter may be a prefix/contains match; require an exact title (and path if given).
	var hit map[string]any
	for _, s := range list {
		t, _ := s["Title"].(string)
		fp, _ := s["FolderPath"].(string)
		if hit == nil && t == title && (ref["path"] == "" || strings.Trim(fp, "/") == strings.Trim(ref["path"], "/")) {
			hit = s
			continue
		}
		for _, k := range []string{"Password", "Text"} { // drop any other decrypted values we were sent
			delete(s, k)
		}
	}
	if hit == nil {
		return nil, fmt.Errorf("%w: %s", provider.ErrNotFound, title)
	}
	if id, _ := hit["Id"].(string); id == "" {
		return nil, fmt.Errorf("%w: %s", provider.ErrNotFound, title)
	}
	return hit, nil
}

// Revalidate reports whether the secret is unchanged since marker. It lists the secret
// WITHOUT asking the vault to decrypt, so no value is read; the item's
// SecretValueModifiedOn (or ModifiedOn on older servers) is the marker.
func (p *Provider) Revalidate(ctx context.Context, ref provider.Ref, want string) (bool, error) {
	if want == "" || ref["title"] == "" {
		return false, nil
	}
	item, err := p.find(ctx, ref, false)
	if err != nil {
		return false, err
	}
	cur := str(item["SecretValueModifiedOn"])
	if cur == "" {
		cur = str(item["ModifiedOn"])
	}
	return cur != "" && cur == want, nil
}

func str(v any) string { s, _ := v.(string); return s }

func lower(m map[string]any) map[string]string {
	out := map[string]string{}
	for k, v := range m {
		if s, ok := v.(string); ok {
			out[strings.ToLower(k)] = s
		}
	}
	return out
}

func (p *Provider) Ping(ctx context.Context) error { return p.c.Ping(ctx) }
