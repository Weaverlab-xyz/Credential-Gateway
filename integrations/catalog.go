// Package integrations is the catalog of ready-made integrations: one YAML file per
// entry under entries/ is the single source of truth. The console's Integrations tab,
// the generated docs (README.md and docs/*.md) and the tests all read the same files.
//
// There are two kinds of entry:
//
//	proxy: an HTTP API the gateway injects a credential into; the entry carries a
//	       connector template and the exact header/parameter it must produce (verified by tests).
//	ccp:   a tool that natively speaks the CCP API; the entry carries setup steps and snippets.
package integrations

import (
	"embed"
	"fmt"
	"io/fs"
	"regexp"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/Weaverlab-xyz/Credential-Gateway/internal/connector"
)

//go:embed entries/*.yaml
var entriesFS embed.FS

// Entry is one catalog listing.
type Entry struct {
	ID          string   `yaml:"id"`
	Name        string   `yaml:"name"`
	Vendor      string   `yaml:"vendor"`
	Category    string   `yaml:"category"`
	Pattern     string   `yaml:"pattern"` // proxy | ccp
	Summary     string   `yaml:"summary"`
	Description string   `yaml:"description"`
	Tags        []string `yaml:"tags"`
	DocsURL     string   `yaml:"docs_url"`
	Secret      Secret   `yaml:"secret"`

	// proxy entries
	Connector    *Template `yaml:"connector,omitempty"`
	HostEditable bool      `yaml:"host_editable,omitempty"`
	HostHint     string    `yaml:"host_hint,omitempty"`
	Verify       *Verify   `yaml:"verify,omitempty"`
	Test         []string  `yaml:"test,omitempty"`

	// ccp entries
	Setup    string    `yaml:"setup,omitempty"`
	Snippets []Snippet `yaml:"snippets,omitempty"`
	// Status is "tested" or "from-docs" (written from the tool's public documentation, not yet run
	// against the gateway). Shown in the docs so nobody has to guess.
	Status string `yaml:"status,omitempty"`

	Notes []string `yaml:"notes,omitempty"`
}

// Secret says what the Safe secret must contain for the entry to work.
type Secret struct {
	Describe string   `yaml:"describe"`
	Fields   []string `yaml:"fields"`
}

// Template is the connector part of a proxy entry.
type Template struct {
	Match  connector.Match  `yaml:"match"`
	Inject connector.Inject `yaml:"inject"`
}

// Verify is what applying the connector to a request must produce, given the test
// secret (username "svc-user", password "SECRET"). It is checked by the tests.
type Verify struct {
	Header     string `yaml:"header,omitempty"`
	QueryParam string `yaml:"query_param,omitempty"`
	Value      string `yaml:"value"`
}

type Snippet struct {
	Title string `yaml:"title"`
	Lang  string `yaml:"lang"`
	Code  string `yaml:"code"`
}

var idRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]*$`)

// Load returns every entry, validated and sorted by category then name.
func Load() ([]Entry, error) {
	files, err := fs.Glob(entriesFS, "entries/*.yaml")
	if err != nil {
		return nil, err
	}
	var out []Entry
	seen := map[string]bool{}
	for _, f := range files {
		b, err := entriesFS.ReadFile(f)
		if err != nil {
			return nil, err
		}
		var e Entry
		dec := yaml.NewDecoder(strings.NewReader(string(b)))
		dec.KnownFields(true)
		if err := dec.Decode(&e); err != nil {
			return nil, fmt.Errorf("%s: %w", f, err)
		}
		if want := strings.TrimSuffix(strings.TrimPrefix(f, "entries/"), ".yaml"); e.ID != want {
			return nil, fmt.Errorf("%s: id %q must match the file name", f, e.ID)
		}
		if err := e.Validate(); err != nil {
			return nil, fmt.Errorf("%s: %w", f, err)
		}
		if seen[e.ID] {
			return nil, fmt.Errorf("duplicate id %q", e.ID)
		}
		seen[e.ID] = true
		out = append(out, e)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Category != out[j].Category {
			return out[i].Category < out[j].Category
		}
		return out[i].Name < out[j].Name
	})
	return out, nil
}

// Validate checks that an entry is complete and consistent for its pattern.
func (e Entry) Validate() error {
	if !idRe.MatchString(e.ID) {
		return fmt.Errorf("id %q must be lowercase letters, digits and dashes", e.ID)
	}
	for name, v := range map[string]string{"name": e.Name, "vendor": e.Vendor, "category": e.Category, "summary": e.Summary, "description": e.Description} {
		if strings.TrimSpace(v) == "" {
			return fmt.Errorf("%s is required", name)
		}
	}
	if !strings.HasPrefix(e.DocsURL, "https://") {
		return fmt.Errorf("docs_url must be an https URL")
	}
	switch e.Pattern {
	case "proxy":
		if e.Connector == nil || e.Connector.Match.Host == "" || e.Connector.Inject.Type == "" {
			return fmt.Errorf("a proxy entry needs connector.match.host and connector.inject.type")
		}
		if len(e.Secret.Fields) == 0 || e.Secret.Describe == "" {
			return fmt.Errorf("a proxy entry must say what the secret contains")
		}
		if e.Verify == nil || e.Verify.Value == "" || (e.Verify.Header == "") == (e.Verify.QueryParam == "") {
			return fmt.Errorf("a proxy entry needs verify with a value and exactly one of header / query_param")
		}
		if len(e.Test) == 0 {
			return fmt.Errorf("a proxy entry needs at least one test command")
		}
		if e.HostEditable && e.HostHint == "" {
			return fmt.Errorf("host_editable entries need a host_hint")
		}
	case "ccp":
		if e.Connector != nil {
			return fmt.Errorf("a ccp entry must not have a connector")
		}
		if strings.TrimSpace(e.Setup) == "" || len(e.Snippets) == 0 {
			return fmt.Errorf("a ccp entry needs setup steps and at least one snippet")
		}
		if e.Status != "tested" && e.Status != "from-docs" {
			return fmt.Errorf("a ccp entry's status must be tested or from-docs")
		}
	default:
		return fmt.Errorf("pattern must be proxy or ccp, got %q", e.Pattern)
	}
	return nil
}

// ConnectorYAML renders the connector file for a proxy entry. name, provider, ref and
// callers are what the admin chooses; everything else comes from the template.
func (e Entry) ConnectorYAML(name, provider string, ref map[string]string, callers []string) ([]byte, error) {
	if e.Connector == nil {
		return nil, fmt.Errorf("%s is not a proxy entry", e.ID)
	}
	var b strings.Builder
	fmt.Fprintf(&b, "name: %s\nmatch:\n  host: %s\n", name, yamlStr(e.Connector.Match.Host))
	if e.Connector.Match.PathPrefix != "" {
		fmt.Fprintf(&b, "  path_prefix: %s\n", yamlStr(e.Connector.Match.PathPrefix))
	}
	fmt.Fprintf(&b, "provider: %s\n", provider)
	if len(ref) > 0 {
		b.WriteString("ref:\n")
		keys := make([]string, 0, len(ref))
		for k := range ref {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			fmt.Fprintf(&b, "  %s: %s\n", k, yamlStr(ref[k]))
		}
	}
	in := e.Connector.Inject
	b.WriteString("inject:\n")
	for _, kv := range [][2]string{{"type", in.Type}, {"header", in.Header}, {"prefix", in.Prefix}, {"field", in.Field}, {"param", in.Param},
		{"template", in.Template}, {"username_field", in.UsernameField}, {"password_field", in.PasswordField}} {
		if kv[1] != "" {
			fmt.Fprintf(&b, "  %s: %s\n", kv[0], yamlStr(kv[1]))
		}
	}
	if len(callers) > 0 {
		quoted := make([]string, len(callers))
		for i, c := range callers {
			quoted[i] = yamlStr(c)
		}
		fmt.Fprintf(&b, "callers: [%s]\n", strings.Join(quoted, ", "))
	}
	return []byte(b.String()), nil
}

// yamlStr quotes a scalar only when YAML would misread it.
func yamlStr(s string) string {
	if s == "" || strings.ContainsAny(s, ":#{}[],&*!|>'\"%@`") || strings.HasPrefix(s, " ") || strings.HasSuffix(s, " ") || strings.HasPrefix(s, "-") {
		return fmt.Sprintf("%q", s)
	}
	return s
}
