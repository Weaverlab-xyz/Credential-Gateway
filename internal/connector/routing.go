package connector

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
)

var validMethods = map[string]bool{
	http.MethodGet: true, http.MethodHead: true, http.MethodPost: true, http.MethodPut: true,
	http.MethodPatch: true, http.MethodDelete: true, http.MethodOptions: true,
}

var headerName = regexp.MustCompile("^[!#$%&'*+.^_`|~0-9A-Za-z-]+$")

// Headers that carry or imply a credential cannot be set from configuration: that would put a
// secret in a config file. Credentials come from a Safe through inject.
var credentialish = regexp.MustCompile(`(?i)(auth|token|secret|passw|api[-_]?key|credential|cookie|session|signature)`)

// Headers the gateway or the HTTP library owns.
var reserved = map[string]bool{
	"Host": true, "Content-Length": true, "Transfer-Encoding": true, "Connection": true, "Keep-Alive": true,
	"Te": true, "Trailer": true, "Upgrade": true, "Proxy-Connection": true, "Proxy-Authenticate": true,
}

func (c *Connector) validateRouting() error {
	seen := map[string]bool{}
	for i, m := range c.Match.Methods {
		m = strings.ToUpper(strings.TrimSpace(m))
		if !validMethods[m] {
			return fmt.Errorf("connector %s: match.methods %q is not one of GET, HEAD, POST, PUT, PATCH, DELETE, OPTIONS", c.Name, c.Match.Methods[i])
		}
		if seen[m] {
			return fmt.Errorf("connector %s: match.methods lists %s twice", c.Name, m)
		}
		seen[m] = true
		c.Match.Methods[i] = m
	}
	for k, v := range c.RequestHeaders.Set {
		ck := http.CanonicalHeaderKey(k)
		switch {
		case !headerName.MatchString(k):
			return fmt.Errorf("connector %s: request_headers.set has an invalid header name %q", c.Name, k)
		case reserved[ck] || strings.HasPrefix(ck, "Proxy-"):
			return fmt.Errorf("connector %s: request_headers.set cannot set %s", c.Name, ck)
		case credentialish.MatchString(k):
			return fmt.Errorf("connector %s: request_headers.set cannot set %s: credentials are never put in configuration. Use inject to take one from a Safe", c.Name, ck)
		case strings.ContainsAny(v, "\r\n"):
			return fmt.Errorf("connector %s: request_headers.set %s has a line break in its value", c.Name, ck)
		}
	}
	if c.ScrubMaxBytes < 0 || (c.ScrubMaxBytes > 0 && !c.ScrubResponseBody) {
		return fmt.Errorf("connector %s: scrub_max_bytes must be positive and only applies with scrub_response_body: true", c.Name)
	}
	for _, list := range [][]string{c.RequestHeaders.Remove, c.StripResponseHeaders} {
		for _, k := range list {
			if !headerName.MatchString(k) {
				return fmt.Errorf("connector %s: %q is not a valid header name", c.Name, k)
			}
		}
	}
	return nil
}

func (c *Connector) allowsMethod(method string) bool {
	if len(c.Match.Methods) == 0 {
		return true
	}
	for _, m := range c.Match.Methods {
		if strings.EqualFold(m, method) {
			return true
		}
	}
	return false
}

// checkOverlaps refuses two connectors that would claim the same requests: same host and path
// prefix with methods that intersect, or both open to any method. Which one answered would
// otherwise depend on file order.
func (s *Set) checkOverlaps() error {
	for i, a := range s.list {
		for _, b := range s.list[i+1:] {
			if a.Match.Host != b.Match.Host || a.Match.PathPrefix != b.Match.PathPrefix {
				continue
			}
			if methodsOverlap(a.Match.Methods, b.Match.Methods) {
				return fmt.Errorf("connectors %q and %q match the same requests (host %s, path %q): make their methods differ or their paths differ", a.Name, b.Name, a.Match.Host, a.Match.PathPrefix)
			}
		}
	}
	return nil
}

// methodsOverlap reports whether two connectors on the same host and path would both claim a
// request. A connector that names methods is more specific than one open to any method, so that
// pair is fine (the specific one wins for its methods); two open ones, or two whose methods
// intersect, are ambiguous.
func methodsOverlap(a, b []string) bool {
	if len(a) == 0 && len(b) == 0 {
		return true
	}
	if len(a) == 0 || len(b) == 0 {
		return false
	}
	for _, x := range a {
		for _, y := range b {
			if x == y {
				return true
			}
		}
	}
	return false
}

// ShapeRequest applies the connector's header rules. It runs before the credential is injected, so
// nothing configured here can override or capture the credential.
func (c *Connector) ShapeRequest(r *http.Request) {
	for _, k := range c.RequestHeaders.Remove {
		r.Header.Del(k)
	}
	for k, v := range c.RequestHeaders.Set {
		r.Header.Set(k, v)
	}
}

// ShapeResponse removes the headers the connector strips, and any response header whose value
// contains the credential that was injected (an API that echoes it back). It reports whether a
// credential echo was removed. secrets are the injected values; short ones are ignored because a
// substring match on a short value would remove harmless headers.
func (c *Connector) ShapeResponse(h http.Header, secrets []string) (echoed bool) {
	for _, k := range c.StripResponseHeaders {
		h.Del(k)
	}
	for name, vals := range h {
		if carries(vals, secrets) {
			h.Del(name)
			echoed = true
		}
	}
	return echoed
}

func carries(vals, secrets []string) bool {
	for _, v := range vals {
		for _, s := range secrets {
			if len(s) >= minScrubLen && strings.Contains(v, s) {
				return true
			}
		}
	}
	return false
}

const minScrubLen = 6

// DefaultScrubMax is the largest response body scanned when the connector sets no scrub_max_bytes.
const DefaultScrubMax = 2 << 20

// Redacted replaces a credential found in a response body.
const Redacted = "[REDACTED]"

// scrubVariants returns the forms a credential may take when an API echoes it: as is, URL-encoded,
// and base64 (standard and URL-safe, with and without padding), most specific first.
func scrubVariants(secrets []string) [][]byte {
	seen := map[string]bool{}
	var out [][]byte
	add := func(v string) {
		if len(v) >= minScrubLen && !seen[v] {
			seen[v] = true
			out = append(out, []byte(v))
		}
	}
	for _, s := range secrets {
		if len(s) < minScrubLen {
			continue
		}
		add(s)
		add(url.QueryEscape(s))
		add(url.PathEscape(s))
		b := []byte(s)
		add(base64.StdEncoding.EncodeToString(b))
		add(base64.RawStdEncoding.EncodeToString(b))
		add(base64.URLEncoding.EncodeToString(b))
		add(base64.RawURLEncoding.EncodeToString(b))
	}
	// longer first, so a secret that contains another is replaced whole
	sort.Slice(out, func(i, j int) bool { return len(out[i]) > len(out[j]) })
	return out
}

// ScrubBody replaces every occurrence of the credentials (and their URL-encoded and base64 forms)
// in body, returning the new body and how many replacements it made.
func ScrubBody(body []byte, secrets []string) ([]byte, int) {
	n := 0
	for _, v := range scrubVariants(secrets) {
		if c := bytes.Count(body, v); c > 0 {
			body = bytes.ReplaceAll(body, v, []byte(Redacted))
			n += c
		}
	}
	return body, n
}

// Secrets returns the values of the secret fields worth scrubbing from a response.
func Secrets(fields map[string]string) []string {
	out := make([]string, 0, len(fields))
	for _, v := range fields {
		if len(v) >= minScrubLen {
			out = append(out, v)
		}
	}
	return out
}
