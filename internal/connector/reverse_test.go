package connector

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func loadYAML(t *testing.T, files map[string]string) (*Set, error) {
	t.Helper()
	dir := t.TempDir()
	for n, s := range files {
		if err := os.WriteFile(filepath.Join(dir, n), []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return Load(dir)
}

func rc(name, host, extra string) string {
	return "name: " + name + "\nmatch: {host: " + host + "}\nprovider: p\nref: {k: v}\ninject: {type: bearer}\ncallers: [a]\n" + extra
}

func TestReverseSettingsAreValidated(t *testing.T) {
	for name, tc := range map[string]struct{ extra, want string }{
		"no path":             {"reverse: {enabled: true}\n", "reverse.path"},
		"oauth not enabled":   {"reverse: {oauth: true}\n", "not enabled"},
		"path without slash":  {"reverse: {enabled: true, path: mcp}\n", "reverse.path"},
		"trailing slash":      {"reverse: {enabled: true, path: /mcp/}\n", "reverse.path"},
		"dot segment":         {"reverse: {enabled: true, path: /a/../b}\n", "reverse.path"},
		"odd characters":      {"reverse: {enabled: true, path: \"/a b\"}\n", "reverse.path"},
		"upstream dot":        {"reverse: {enabled: true, path: /m, upstream_path: /a/../b}\n", "upstream_path"},
		"upstream no slash":   {"reverse: {enabled: true, path: /m, upstream_path: mcp}\n", "upstream_path"},
		"settings but off":    {"reverse: {path: /m}\n", "not enabled"},
		"scrub with reverse":  {"scrub_response_body: true\nreverse: {enabled: true, path: /m}\n", "scrub_response_body"},
		"outside path_prefix": {"reverse: {enabled: true, path: /m, upstream_path: /x}\n", "outside"},
	} {
		extra := tc.extra
		files := map[string]string{"a.yaml": rc("a", "h.example", extra)}
		if name == "outside path_prefix" {
			files["a.yaml"] = "name: a\nmatch: {host: h.example, path_prefix: /mcp}\nprovider: p\nref: {k: v}\ninject: {type: bearer}\ncallers: [a]\n" + extra
		}
		if _, err := loadYAML(t, files); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Fatalf("%s: %v should mention %q", name, err, tc.want)
		}
	}
	if _, err := loadYAML(t, map[string]string{"a.yaml": rc("a", "h.example", "reverse: {enabled: true, path: /pathfinder, upstream_path: /mcp/}\n")}); err != nil {
		t.Fatalf("a valid reverse connector: %v", err)
	}
}

func TestTwoConnectorsCannotClaimOneReversePath(t *testing.T) {
	_, err := loadYAML(t, map[string]string{
		"a.yaml": rc("a", "one.example", "reverse: {enabled: true, path: /m}\n"),
		"b.yaml": rc("b", "two.example", "reverse: {enabled: true, path: /m}\n"),
	})
	if err == nil || !strings.Contains(err.Error(), "reverse path") {
		t.Fatalf("%v", err)
	}
	// split by method is fine
	if _, err := loadYAML(t, map[string]string{
		"a.yaml": "name: a\nmatch: {host: one.example, methods: [GET]}\nprovider: p\nref: {k: v}\ninject: {type: bearer}\ncallers: [a]\nreverse: {enabled: true, path: /m}\n",
		"b.yaml": "name: b\nmatch: {host: two.example, methods: [POST]}\nprovider: p\nref: {k: v}\ninject: {type: bearer}\ncallers: [a]\nreverse: {enabled: true, path: /m}\n",
	}); err != nil {
		t.Fatalf("methods differ: %v", err)
	}
}

func TestFindReverseMatchesOnSegmentBoundariesAndOnlyExposedConnectors(t *testing.T) {
	s, err := loadYAML(t, map[string]string{
		"a.yaml": rc("a", "one.example", "reverse: {enabled: true, path: /m, upstream_path: /mcp}\n"),
		"b.yaml": rc("b", "two.example", "reverse: {enabled: true, path: /m/deep}\n"),
		"c.yaml": rc("c", "three.example", ""), // not exposed
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ path, want, rest string }{
		{"/m", "a", ""}, {"/m/x", "a", "/x"}, {"/m/deep", "b", ""}, {"/m/deep/y", "b", "/y"},
		{"/mx", "", ""}, {"/m/../m", "", ""}, {"/other", "", ""}, {"/", "", ""},
	} {
		c, rest := s.FindReverse(tc.path, "GET")
		got := ""
		if c != nil {
			got = c.Name
		}
		if got != tc.want || rest != tc.rest {
			t.Fatalf("%s: %q %q, want %q %q", tc.path, got, rest, tc.want, tc.rest)
		}
	}
	a, _ := s.FindReverse("/m/x", "GET")
	if p, ok := a.UpstreamPathFor("/x"); !ok || p != "/mcp/x" {
		t.Fatalf("%q %v", p, ok)
	}
	if p, ok := a.UpstreamPathFor(""); !ok || p != "/mcp" {
		t.Fatalf("%q %v", p, ok)
	}
}
