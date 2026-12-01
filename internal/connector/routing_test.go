package connector

import (
	"encoding/base64"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func load(t *testing.T, files map[string]string) (*Set, error) {
	t.Helper()
	dir := t.TempDir()
	for n, y := range files {
		if err := os.WriteFile(filepath.Join(dir, n), []byte(y), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return Load(dir)
}

const head = "provider: p\nref: {path: a}\ninject: {type: bearer}\ncallers: [app]\n"

func find(s *Set, method, path string) string {
	u, _ := url.Parse("http://api.example.com" + path)
	if c := s.Find("api.example.com", method, u); c != nil {
		return c.Name
	}
	return ""
}

func TestConnectorsSplitByMethod(t *testing.T) {
	s, err := load(t, map[string]string{
		"read.yaml":  "name: read\nmatch: {host: api.example.com, methods: [get, HEAD]}\n" + head,
		"write.yaml": "name: write\nmatch: {host: api.example.com, methods: [POST, PUT, DELETE]}\n" + head,
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ method, want string }{
		{"GET", "read"}, {"HEAD", "read"}, {"POST", "write"}, {"DELETE", "write"},
		{"PATCH", ""}, // no connector allows PATCH: refused like any unknown destination
	} {
		if got := find(s, tc.method, "/x"); got != tc.want {
			t.Fatalf("%s: got %q want %q", tc.method, got, tc.want)
		}
	}
}

func TestLongestPathStillWinsAndANamedMethodBeatsAny(t *testing.T) {
	s, err := load(t, map[string]string{
		"any.yaml":     "name: any\nmatch: {host: api.example.com, path_prefix: /v1}\n" + head,
		"deep.yaml":    "name: deep\nmatch: {host: api.example.com, path_prefix: /v1/admin}\n" + head,
		"getonly.yaml": "name: getonly\nmatch: {host: api.example.com, path_prefix: /v1, methods: [GET]}\n" + head,
	})
	if s == nil {
		t.Fatalf("a method-specific and an any-method connector on the same path may coexist, but: %v", err)
	}
	if got := find(s, "GET", "/v1/things"); got != "getonly" {
		t.Fatalf("a connector naming the method beats one for any: %q", got)
	}
	if got := find(s, "POST", "/v1/things"); got != "any" {
		t.Fatalf("other methods fall back to the open connector: %q", got)
	}
	if got := find(s, "GET", "/v1/admin/users"); got != "deep" {
		t.Fatalf("the longest path prefix still wins: %q", got)
	}
}

func TestOverlappingConnectorsAreRefused(t *testing.T) {
	_, err := load(t, map[string]string{
		"a.yaml": "name: a\nmatch: {host: api.example.com}\n" + head,
		"b.yaml": "name: b\nmatch: {host: api.example.com}\n" + head,
	})
	if err == nil || !strings.Contains(err.Error(), "match the same requests") {
		t.Fatalf("two connectors for the same host and path must be refused, got %v", err)
	}
	_, err = load(t, map[string]string{
		"a.yaml": "name: a\nmatch: {host: api.example.com, methods: [GET, POST]}\n" + head,
		"b.yaml": "name: b\nmatch: {host: api.example.com, methods: [POST]}\n" + head,
	})
	if err == nil {
		t.Fatal("overlapping method sets must be refused")
	}
}

func TestRoutingAndHeaderRulesAreValidated(t *testing.T) {
	for name, tc := range map[string]struct{ yaml, want string }{
		"bad method":        {"match: {host: h, methods: [FETCH]}\n", "match.methods"},
		"duplicate method":  {"match: {host: h, methods: [GET, get]}\n", "twice"},
		"credential header": {"match: {host: h}\nrequest_headers: {set: {X-Api-Key: abcdef}}\n", "credentials are never put in configuration"},
		"authorization":     {"match: {host: h}\nrequest_headers: {set: {Authorization: x}}\n", "credentials are never put in configuration"},
		"host header":       {"match: {host: h}\nrequest_headers: {set: {Host: evil}}\n", "cannot set Host"},
		"proxy header":      {"match: {host: h}\nrequest_headers: {set: {Proxy-Foo: x}}\n", "cannot set"},
		"line break":        {"match: {host: h}\nrequest_headers: {set: {X-Team: \"a\\r\\nX-Evil: 1\"}}\n", "line break"},
		"bad header name":   {"match: {host: h}\nrequest_headers: {remove: [\"bad name\"]}\n", "not a valid header name"},
		"harmless set":      {"match: {host: h}\nrequest_headers: {set: {X-Team: billing, Accept: application/json}, remove: [Cookie]}\nstrip_response_headers: [Server]\n", ""},
	} {
		_, err := load(t, map[string]string{"c.yaml": "name: c\n" + tc.yaml + head})
		switch {
		case tc.want == "" && err != nil:
			t.Fatalf("%s: unexpected %v", name, err)
		case tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)):
			t.Fatalf("%s: error %v should mention %q", name, err, tc.want)
		}
	}
}

func TestResponseHeadersLoseTheCredentialAndTheStrippedOnes(t *testing.T) {
	c := &Connector{StripResponseHeaders: []string{"Server"}}
	h := http.Header{}
	h.Set("Server", "nginx")
	h.Set("X-Echo", "you sent Bearer supersecretvalue123")
	h.Set("X-Safe", "fine")
	h.Set("X-Short", "abc") // shorter than the scrub threshold
	echoed := c.ShapeResponse(h, []string{"supersecretvalue123", "abc"})
	if !echoed || h.Get("X-Echo") != "" || h.Get("Server") != "" {
		t.Fatalf("echo and stripped headers must go: %v", h)
	}
	if h.Get("X-Safe") != "fine" || h.Get("X-Short") != "abc" {
		t.Fatalf("harmless headers (and values too short to match safely) stay: %v", h)
	}
}

func TestRequestHeadersAreShapedBeforeInjection(t *testing.T) {
	c := &Connector{RequestHeaders: HeaderOps{Set: map[string]string{"X-Team": "billing"}, Remove: []string{"Cookie"}}}
	r, _ := http.NewRequest("GET", "http://h/", nil)
	r.Header.Set("Cookie", "session=1")
	r.Header.Set("X-Team", "someone-else")
	c.ShapeRequest(r)
	if r.Header.Get("Cookie") != "" || r.Header.Get("X-Team") != "billing" {
		t.Fatalf("headers: %v", r.Header)
	}
}

func TestScrubBodyRemovesTheCredentialInItsCommonForms(t *testing.T) {
	secret := "s3cret/value+1234"
	enc := base64.StdEncoding.EncodeToString([]byte(secret))
	body := []byte("plain " + secret + " | url " + url.QueryEscape(secret) + " | b64 " + enc + " | harmless text")
	out, n := ScrubBody(body, []string{secret, "abc"}) // the short one is ignored
	if n != 3 || strings.Contains(string(out), secret) || strings.Contains(string(out), enc) || strings.Contains(string(out), url.QueryEscape(secret)) {
		t.Fatalf("scrub: n=%d %q", n, out)
	}
	if !strings.Contains(string(out), "harmless text") || strings.Count(string(out), Redacted) != 3 {
		t.Fatalf("only the credential may change: %q", out)
	}
	if out2, n2 := ScrubBody([]byte("nothing here"), []string{secret}); n2 != 0 || string(out2) != "nothing here" {
		t.Fatal("a clean body is untouched")
	}
}

func TestScrubSettingsAreValidated(t *testing.T) {
	for name, tc := range map[string]struct{ yaml, want string }{
		"ok":               {"scrub_response_body: true\nscrub_max_bytes: 4096\n", ""},
		"max without flag": {"scrub_max_bytes: 4096\n", "only applies"},
		"negative":         {"scrub_response_body: true\nscrub_max_bytes: -1\n", "positive"},
	} {
		_, err := load(t, map[string]string{"c.yaml": "name: c\nmatch: {host: h}\n" + tc.yaml + head})
		switch {
		case tc.want == "" && err != nil:
			t.Fatalf("%s: %v", name, err)
		case tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)):
			t.Fatalf("%s: %v should mention %q", name, err, tc.want)
		}
	}
}
