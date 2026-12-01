package integrations

import (
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Weaverlab-xyz/Credential-Gateway/internal/connector"
)

func mustLoad(t *testing.T) []Entry {
	t.Helper()
	entries, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	return entries
}

func TestCatalogLoadsAndIsSubstantial(t *testing.T) {
	entries := mustLoad(t)
	if len(entries) < 20 {
		t.Fatalf("expected a substantial catalog, got %d entries", len(entries))
	}
	patterns := map[string]int{}
	for _, e := range entries {
		patterns[e.Pattern]++
	}
	if patterns["proxy"] < 15 || patterns["ccp"] < 2 {
		t.Fatalf("catalog should cover both patterns: %v", patterns)
	}
}

// Every proxy entry must produce exactly the header or parameter it declares, and must
// never let a client-supplied credential through. This is what stops an entry from
// claiming something it does not do.
func TestEveryProxyEntryProducesExactlyWhatItDeclares(t *testing.T) {
	secret := map[string]string{"username": "svc-user", "password": "SECRET"}
	for _, e := range mustLoad(t) {
		if e.Pattern != "proxy" {
			continue
		}
		t.Run(e.ID, func(t *testing.T) {
			y, err := e.ConnectorYAML(e.ID, "p", map[string]string{"path": "a/b"}, []string{"c"})
			if err != nil {
				t.Fatal(err)
			}
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, e.ID+".yaml"), y, 0o600); err != nil {
				t.Fatal(err)
			}
			set, err := connector.Load(dir)
			if err != nil {
				t.Fatalf("the generated connector is invalid: %v\n%s", err, y)
			}
			c := set.All()[0]
			if c.Match.Host != e.Connector.Match.Host || c.Match.PathPrefix != e.Connector.Match.PathPrefix {
				t.Fatalf("host/prefix did not round-trip: %+v vs %+v\n%s", c.Match, e.Connector.Match, y)
			}

			req, _ := http.NewRequest("GET", "http://"+c.Match.Host+c.Match.PathPrefix+"/x", nil)
			req.Header.Set("Authorization", "Bearer client-smuggled")
			req.Header.Set("Proxy-Authorization", "Basic client-smuggled")
			if err := c.Apply(req, secret); err != nil {
				t.Fatalf("apply: %v", err)
			}
			if e.Verify.Header != "" {
				if got := req.Header.Get(e.Verify.Header); got != e.Verify.Value {
					t.Fatalf("header %s = %q, entry declares %q", e.Verify.Header, got, e.Verify.Value)
				}
			} else if got := req.URL.Query().Get(e.Verify.QueryParam); got != e.Verify.Value {
				t.Fatalf("query %s = %q, entry declares %q", e.Verify.QueryParam, got, e.Verify.Value)
			}
			for k, vs := range req.Header {
				for _, v := range vs {
					if strings.Contains(v, "client-smuggled") {
						t.Fatalf("a client-supplied credential survived in %s", k)
					}
				}
			}
		})
	}
}

// The secret fields an entry advertises must cover what its injection reads.
func TestAdvertisedSecretFieldsCoverWhatIsInjected(t *testing.T) {
	for _, e := range mustLoad(t) {
		if e.Pattern != "proxy" {
			continue
		}
		have := map[string]bool{}
		for _, f := range e.Secret.Fields {
			have[f] = true
		}
		in := e.Connector.Inject
		need := []string{}
		switch in.Type {
		case "basic":
			need = []string{"username", "password"}
		case "bearer", "header", "query":
			need = []string{"password"}
		case "template":
			for _, f := range []string{"password", "username", "address"} {
				if strings.Contains(in.Template, "."+f) {
					need = append(need, f)
				}
			}
		}
		for _, f := range need {
			if !have[f] {
				t.Errorf("%s: injection reads %q but secret.fields is %v", e.ID, f, e.Secret.Fields)
			}
		}
	}
}

func TestEntryIDsMatchFileNamesAndAreUnique(t *testing.T) {
	// Count the embedded files (what the gateway ships), not the working directory.
	files, err := fs.Glob(entriesFS, "entries/*.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if loaded := mustLoad(t); len(files) != len(loaded) {
		t.Fatalf("%d files but %d entries loaded", len(files), len(loaded))
	}
}

func TestInvalidEntriesAreRejected(t *testing.T) {
	good := mustLoad(t)[0]
	for name, mutate := range map[string]func(*Entry){
		"bad id":              func(e *Entry) { e.ID = "Bad ID" },
		"no summary":          func(e *Entry) { e.Summary = "" },
		"http docs":           func(e *Entry) { e.DocsURL = "http://example.com" },
		"unknown pattern":     func(e *Entry) { e.Pattern = "magic" },
		"proxy w/o connector": func(e *Entry) { e.Pattern, e.Connector = "proxy", nil },
		"proxy w/o verify":    func(e *Entry) { e.Pattern = "proxy"; e.Verify = nil },
	} {
		e := good
		mutate(&e)
		if err := e.Validate(); err == nil {
			t.Errorf("%s: expected a validation error", name)
		}
	}
}

// The generated pages must match the entries, so docs can never drift from the YAML.
func TestGeneratedDocsAreUpToDate(t *testing.T) {
	entries := mustLoad(t)
	check := func(path, want string) {
		got, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("%s is missing: run `go run ./tools/gen-integration-docs` from the repository root", path)
		}
		if strings.ReplaceAll(string(got), "\r\n", "\n") != want {
			t.Fatalf("%s is out of date: run `go run ./tools/gen-integration-docs` from the repository root", path)
		}
	}
	check("README.md", RenderIndex(entries))
	for _, e := range entries {
		check(filepath.Join("docs", e.ID+".md"), RenderDoc(e))
	}
	docs, _ := filepath.Glob("docs/*.md")
	if len(docs) != len(entries) {
		t.Fatalf("docs/ has %d pages for %d entries: remove stale pages and regenerate", len(docs), len(entries))
	}
}
