package connector

import "testing"

// A connector's path_prefix scopes which paths get its credential. It must hold on segment boundaries,
// and a path that a destination would resolve out of the prefix must match nothing.
func TestPathPrefixIsASegmentBoundary(t *testing.T) {
	s, err := load(t, map[string]string{
		"v1.yaml":    "name: v1\nmatch: {host: api.example.com, path_prefix: /v1}\n" + head,
		"slash.yaml": "name: slash\nmatch: {host: api.example.com, path_prefix: /files/}\n" + head,
	})
	if err != nil {
		t.Fatal(err)
	}
	for path, want := range map[string]string{
		"/v1":        "v1",
		"/v1/":       "v1",
		"/v1/users":  "v1",
		"/v10":       "",
		"/v10/users": "",
		"/v1evil":    "",
		"/files/a":   "slash",
		"/files":     "",
		"/filesx/a":  "",
		"/other":     "",
	} {
		if got := find(s, "GET", path); got != want {
			t.Errorf("%s: got %q, want %q", path, got, want)
		}
	}
}

func TestDotSegmentsMatchNothing(t *testing.T) {
	s, err := load(t, map[string]string{"v1.yaml": "name: v1\nmatch: {host: api.example.com, path_prefix: /v1}\n" + head})
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{"/v1/../admin", "/v1/./x", "/v1/%2e%2e/admin", "/v1/%2E%2E/admin", "/v1/..%2fadmin", "/v1/x/.."} {
		if got := find(s, "GET", p); got != "" {
			t.Errorf("%s matched connector %q", p, got)
		}
	}
	for _, p := range []string{"/v1/a..b", "/v1/.hidden", "/v1/a.b/c", "/v1/...", "/v1/x%2fy"} {
		if got := find(s, "GET", p); got != "v1" {
			t.Errorf("%s should match v1, got %q", p, got)
		}
	}
	if !HasDotSegment("/a/../b") || HasDotSegment("/a/b..c/d") {
		t.Error("HasDotSegment")
	}
}
