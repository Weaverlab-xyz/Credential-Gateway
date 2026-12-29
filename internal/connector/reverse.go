package connector

import (
	"fmt"
	"regexp"
	"strings"
)

// Reverse exposes a connector on the reverse-proxy listener: a client that cannot use a forward proxy (an MCP
// client given a URL and a header, say) calls https://<gateway><path>/<rest> with its own gateway identity,
// and the gateway forwards to <upstream scheme>://<match.host><upstream_path>/<rest> with the connector's
// credential. The upstream host always comes from the connector, never from the client.
type Reverse struct {
	Enabled      bool   `yaml:"enabled,omitempty"`
	Path         string `yaml:"path,omitempty"`          // public path prefix on the gateway, e.g. /pathfinder
	UpstreamPath string `yaml:"upstream_path,omitempty"` // prefix added on the way to the upstream, e.g. /mcp
	// OAuth makes this connector tell a client without a valid token where to sign in (a 401 with a
	// resource_metadata link, and the metadata document), instead of the uniform 403. Needs reverse.oauth on the
	// listener. It reveals that this path exists, so it is off by default.
	OAuth bool `yaml:"oauth,omitempty"`
}

var (
	reversePath  = regexp.MustCompile(`^(/[A-Za-z0-9._~-]+)+$`)
	upstreamPath = regexp.MustCompile(`^(/[A-Za-z0-9._~%!$&'()*+,;=:@-]+)*$`)
)

func (c *Connector) validateReverse() error {
	r := &c.Reverse
	if !r.Enabled {
		if r.Path != "" || r.UpstreamPath != "" || r.OAuth {
			return fmt.Errorf("connector %s: reverse has settings but is not enabled", c.Name)
		}
		return nil
	}
	if !reversePath.MatchString(r.Path) || HasDotSegment(r.Path) {
		return fmt.Errorf("connector %s: reverse.path %q must start with / and use letters, digits and . _ ~ - only, with no . or .. segment and no trailing /", c.Name, r.Path)
	}
	r.UpstreamPath = strings.TrimRight(r.UpstreamPath, "/")
	if !upstreamPath.MatchString(r.UpstreamPath) || HasDotSegment(r.UpstreamPath) {
		return fmt.Errorf("connector %s: reverse.upstream_path %q must start with / and be a plain path with no . or .. segment", c.Name, r.UpstreamPath)
	}
	if c.ScrubResponseBody {
		return fmt.Errorf("connector %s: reverse cannot be combined with scrub_response_body: a held, scanned body is not a stream", c.Name)
	}
	if c.Match.PathPrefix != "" && !pathMatches(r.UpstreamPath, c.Match.PathPrefix) && !pathMatches(c.Match.PathPrefix, r.UpstreamPath) {
		return fmt.Errorf("connector %s: reverse.upstream_path %q is outside match.path_prefix %q", c.Name, r.UpstreamPath, c.Match.PathPrefix)
	}
	return nil
}

// checkReversePaths refuses two connectors that claim the same public path and method.
func (s *Set) checkReversePaths() error {
	for i, a := range s.list {
		if !a.Reverse.Enabled {
			continue
		}
		for _, b := range s.list[i+1:] {
			if b.Reverse.Enabled && a.Reverse.Path == b.Reverse.Path && methodsOverlap(a.Match.Methods, b.Match.Methods) {
				return fmt.Errorf("connectors %q and %q both claim the reverse path %q: make their methods or their paths differ", a.Name, b.Name, a.Reverse.Path)
			}
		}
	}
	return nil
}

// FindReverse returns the reverse-enabled connector whose public path covers p (on a segment boundary,
// longest first) and that allows the method, with the part of p after the connector's path ("" or "/x").
// A path with dot segments matches nothing.
func (s *Set) FindReverse(p, method string) (c *Connector, rest string) {
	if HasDotSegment(p) {
		return nil, ""
	}
	for _, x := range s.list {
		if !x.Reverse.Enabled || !pathMatches(p, x.Reverse.Path) || !x.allowsMethod(method) {
			continue
		}
		if c == nil || len(x.Reverse.Path) > len(c.Reverse.Path) ||
			(len(x.Reverse.Path) == len(c.Reverse.Path) && len(x.Match.Methods) > 0 && len(c.Match.Methods) == 0) {
			c, rest = x, strings.TrimPrefix(p, x.Reverse.Path)
		}
	}
	return c, rest
}

// UpstreamPathFor is the path the upstream receives for a reverse request whose path after the
// connector's public path is rest. ok is false when that lands outside match.path_prefix.
func (c *Connector) UpstreamPathFor(rest string) (string, bool) {
	p := c.Reverse.UpstreamPath + rest
	if p == "" {
		p = "/"
	}
	return p, pathMatches(p, c.Match.PathPrefix)
}
