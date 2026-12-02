// Package connector loads declarative connector definitions: which outbound
// requests to match, which safe secret to use, and how to inject it.
package connector

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"text/template"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/Weaverlab-xyz/Credential-Gateway/internal/config"
)

type Match struct {
	Host       string `yaml:"host"`        // exact, lower-case; may include :port
	PathPrefix string `yaml:"path_prefix"` // optional
	// Methods restricts the connector to these HTTP methods (GET, HEAD, POST, PUT, PATCH, DELETE,
	// OPTIONS). Empty = any. Two connectors for the same host and path can split by method, for
	// example a read-only credential for GET and another for writes.
	Methods []string `yaml:"methods,omitempty"`
}

// HeaderOps shapes the request the destination sees. They never carry credentials: those come from
// a Safe through inject.
type HeaderOps struct {
	Set    map[string]string `yaml:"set,omitempty"`    // static headers to add (replacing any the client sent)
	Remove []string          `yaml:"remove,omitempty"` // headers to drop, e.g. Cookie, X-Forwarded-For
}

type Inject struct {
	// Type: basic | bearer | header | query | template | oauth2_client_credentials | aws_sigv4
	Type          string `yaml:"type"`
	Header        string `yaml:"header"`         // header (default Authorization/…)
	Param         string `yaml:"param"`          // query: parameter name
	Field         string `yaml:"field"`          // bearer/header/query: secret field (default password)
	UsernameField string `yaml:"username_field"` // basic (default username)
	PasswordField string `yaml:"password_field"` // basic (default password)
	Template      string `yaml:"template"`       // template: text/template with .Fields; e.g. "Token {{.password}}"
	Prefix        string `yaml:"prefix"`         // header: value prefix, e.g. "ApiKey "

	// oauth2_client_credentials: the secret holds the client id and client secret; the gateway
	// exchanges them at TokenURL for a short-lived access token (cached until it expires) and sends
	// that as a Bearer token. The application never sees the client secret or the exchange.
	TokenURL          string `yaml:"token_url,omitempty"`           // the authorization server's token endpoint
	Scope             string `yaml:"scope,omitempty"`               // optional, space-separated
	Audience          string `yaml:"audience,omitempty"`            // optional extra "audience" parameter
	AuthStyle         string `yaml:"auth_style,omitempty"`          // basic (default): HTTP Basic; body: client_id/client_secret in the form
	ClientIDField     string `yaml:"client_id_field,omitempty"`     // default client_id, then username
	ClientSecretField string `yaml:"client_secret_field,omitempty"` // default client_secret, then password

	// aws_sigv4: the secret holds an access key id, secret access key and optional session token;
	// each request is signed with AWS Signature Version 4.
	Region            string `yaml:"region,omitempty"`              // e.g. us-east-1
	Service           string `yaml:"service,omitempty"`             // e.g. execute-api, s3, sts
	AccessKeyField    string `yaml:"access_key_field,omitempty"`    // default access_key_id, then username
	SecretKeyField    string `yaml:"secret_key_field,omitempty"`    // default secret_access_key, then password
	SessionTokenField string `yaml:"session_token_field,omitempty"` // default session_token (optional)
	UnsignedPayload   bool   `yaml:"unsigned_payload,omitempty"`    // sign UNSIGNED-PAYLOAD instead of hashing the body (S3 over https)

	tmpl *template.Template
}

type Connector struct {
	Name           string            `yaml:"name"`
	Match          Match             `yaml:"match"`
	Provider       string            `yaml:"provider"`
	Ref            map[string]string `yaml:"ref"`
	Inject         Inject            `yaml:"inject"`
	Callers        []string          `yaml:"callers"`
	UpstreamScheme string            `yaml:"upstream_scheme"` // https (default) | http
	AllowPlaintext bool              `yaml:"allow_plaintext"` // required for upstream_scheme: http
	// Cache overrides the Safe's default cache policy for this connector.
	Cache config.CachePolicy `yaml:"cache,omitempty"`
	// Limits protects the destination (and the gateway) from a caller that asks for too much.
	Limits Limits `yaml:"limits,omitempty"`
	// Approval makes a human approve before this connector injects a credential for a caller.
	Approval config.Approval `yaml:"approval,omitempty"`
	// RequestHeaders adds or removes headers on the way to the destination.
	RequestHeaders HeaderOps `yaml:"request_headers,omitempty"`
	// StripResponseHeaders removes these headers from the destination's response. A response
	// header that echoes the injected credential is always removed, whatever is listed.
	StripResponseHeaders []string `yaml:"strip_response_headers,omitempty"`
	// ScrubResponseBody removes the injected credential from the destination's response body too
	// (an API that echoes the key in an error message, a debug page). The response is held in memory
	// and scanned, so it is not streamed; one larger than ScrubMaxBytes (default 2 MiB) is refused
	// rather than passed on unscanned. Off by default.
	ScrubResponseBody bool  `yaml:"scrub_response_body,omitempty"`
	ScrubMaxBytes     int64 `yaml:"scrub_max_bytes,omitempty"`
	// AllowInternalUpstream lets this connector reach loopback, link-local and cloud-metadata
	// addresses. Off by default so a connector (or a DNS name) cannot be turned against the
	// gateway's own services or the instance metadata endpoint.
	AllowInternalUpstream bool `yaml:"allow_internal_upstream,omitempty"`
}

// Limits for one connector. Rates are the whole fleet's budget in requests per second (each
// gateway instance takes its share, see fleet_size). Zero means no limit of that kind.
type Limits struct {
	RPS             float64 `yaml:"rps,omitempty"`               // all callers together
	Burst           int     `yaml:"burst,omitempty"`             // bucket size for rps
	CallerRPS       float64 `yaml:"caller_rps,omitempty"`        // each caller separately
	CallerBurst     int     `yaml:"caller_burst,omitempty"`      // bucket size for caller_rps
	ActorRPS        float64 `yaml:"actor_rps,omitempty"`         // each verified actor (an agent run, a pod) separately
	ActorBurst      int     `yaml:"actor_burst,omitempty"`       // bucket size for actor_rps
	MaxConcurrent   int     `yaml:"max_concurrent,omitempty"`    // requests in flight at once, per instance
	MaxRequestBytes int64   `yaml:"max_request_bytes,omitempty"` // largest request body accepted
}

func (l Limits) validate(name string) error {
	if l.RPS < 0 || l.CallerRPS < 0 || l.ActorRPS < 0 || l.ActorBurst < 0 || l.Burst < 0 || l.CallerBurst < 0 || l.MaxConcurrent < 0 || l.MaxRequestBytes < 0 {
		return fmt.Errorf("connector %s: limits must not be negative", name)
	}
	return nil
}

func (c *Connector) validate() error {
	if c.Name == "" || c.Match.Host == "" || c.Provider == "" {
		return fmt.Errorf("connector needs name, match.host and provider")
	}
	if err := c.Cache.Validate("connector " + c.Name); err != nil {
		return err
	}
	if err := c.Limits.validate(c.Name); err != nil {
		return err
	}
	if err := c.validateRouting(); err != nil {
		return err
	}
	if err := c.Approval.Validate("connector " + c.Name); err != nil {
		return err
	}
	c.Match.Host = strings.ToLower(c.Match.Host)
	if c.UpstreamScheme == "" {
		c.UpstreamScheme = "https"
	}
	if c.UpstreamScheme == "http" && !c.AllowPlaintext {
		return fmt.Errorf("connector %s: plaintext upstream requires allow_plaintext: true", c.Name)
	}
	if c.UpstreamScheme != "http" && c.UpstreamScheme != "https" {
		return fmt.Errorf("connector %s: upstream_scheme must be http or https", c.Name)
	}
	switch c.Inject.Type {
	case "basic", "bearer", "header":
	case "query":
		if c.Inject.Param == "" {
			return fmt.Errorf("connector %s: query inject needs param", c.Name)
		}
	case "template":
		if c.Inject.Header == "" || c.Inject.Template == "" {
			return fmt.Errorf("connector %s: template inject needs header and template", c.Name)
		}
		t, err := template.New(c.Name).Option("missingkey=error").Parse(c.Inject.Template)
		if err != nil {
			return fmt.Errorf("connector %s: %w", c.Name, err)
		}
		c.Inject.tmpl = t
	case InjectOAuth2:
		if err := c.validateOAuth2(); err != nil {
			return err
		}
	case InjectAWSSigV4:
		if c.Inject.Region == "" || c.Inject.Service == "" {
			return fmt.Errorf("connector %s: aws_sigv4 inject needs region and service", c.Name)
		}
		if c.Inject.UnsignedPayload && c.UpstreamScheme != "https" {
			return fmt.Errorf("connector %s: unsigned_payload is only allowed over https", c.Name)
		}
	default:
		return fmt.Errorf("connector %s: unknown inject type %q", c.Name, c.Inject.Type)
	}
	return nil
}

// Apply injects credentials into the outbound request, first removing any
// client-supplied credentials so a caller cannot smuggle its own.
func (c *Connector) Apply(r *http.Request, fields map[string]string) error {
	in := &c.Inject
	get := func(name, def string) (string, error) {
		explicit := name
		if name == "" {
			name = def
		}
		v, ok := fields[name]
		if (!ok || v == "") && name == "password" && explicit == "" {
			// Text and File secrets have no password: use their value.
			for _, alt := range []string{"text", "content"} {
				if v2 := fields[alt]; v2 != "" {
					return v2, nil
				}
			}
		}
		if !ok || v == "" {
			return "", fmt.Errorf("secret has no field %q", name)
		}
		return v, nil
	}
	r.Header.Del("Authorization")
	r.Header.Del("Proxy-Authorization")
	switch in.Type {
	case InjectOAuth2:
		// the proxy has already exchanged the client credentials for this token
		tok := fields[AccessTokenField]
		if tok == "" {
			return fmt.Errorf("no access token was obtained")
		}
		r.Header.Set("Authorization", "Bearer "+tok)
	case InjectAWSSigV4:
		return c.signAWS(r, fields, time.Now())
	case "basic":
		u, err := get(in.UsernameField, "username")
		if err != nil {
			return err
		}
		p, err := get(in.PasswordField, "password")
		if err != nil {
			return err
		}
		r.Header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(u+":"+p)))
	case "bearer":
		v, err := get(in.Field, "password")
		if err != nil {
			return err
		}
		r.Header.Set("Authorization", "Bearer "+v)
	case "header":
		v, err := get(in.Field, "password")
		if err != nil {
			return err
		}
		h := in.Header
		if h == "" {
			h = "Authorization"
		}
		r.Header.Del(h)
		r.Header.Set(h, in.Prefix+v)
	case "query":
		v, err := get(in.Field, "password")
		if err != nil {
			return err
		}
		q := r.URL.Query()
		q.Set(in.Param, v)
		r.URL.RawQuery = q.Encode()
	case "template":
		var b bytes.Buffer
		if err := in.tmpl.Execute(&b, fields); err != nil {
			return fmt.Errorf("render template: %w", err)
		}
		r.Header.Del(in.Header)
		r.Header.Set(in.Header, b.String())
	}
	return nil
}

// Set is a loaded group of connectors.
type Set struct{ list []*Connector }

// Load reads every *.yaml / *.yml file in dir.
func Load(dir string) (*Set, error) {
	s := &Set{}
	if dir == "" {
		return s, nil
	}
	ents, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	for _, e := range ents {
		ext := strings.ToLower(filepath.Ext(e.Name()))
		if e.IsDir() || (ext != ".yaml" && ext != ".yml") {
			continue
		}
		b, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			return nil, err
		}
		var c Connector
		if err := yaml.Unmarshal(b, &c); err != nil {
			return nil, fmt.Errorf("%s: %w", e.Name(), err)
		}
		if err := c.validate(); err != nil {
			return nil, fmt.Errorf("%s: %w", e.Name(), err)
		}
		if seen[c.Name] {
			return nil, fmt.Errorf("duplicate connector name %q", c.Name)
		}
		seen[c.Name] = true
		cc := c
		s.list = append(s.list, &cc)
	}
	if err := s.checkOverlaps(); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *Set) All() []*Connector { return s.list }

// Find returns the connector whose host, method and path match, preferring the longest path prefix.
func (s *Set) Find(host, method string, u *url.URL) *Connector {
	host = strings.ToLower(host)
	var best *Connector
	for _, c := range s.list {
		if c.Match.Host != host || !strings.HasPrefix(u.Path, c.Match.PathPrefix) || !c.allowsMethod(method) {
			continue
		}
		// longest path prefix wins; at equal length a connector that names methods beats one for any
		if best == nil || len(c.Match.PathPrefix) > len(best.Match.PathPrefix) ||
			(len(c.Match.PathPrefix) == len(best.Match.PathPrefix) && len(c.Match.Methods) > 0 && len(best.Match.Methods) == 0) {
			best = c
		}
	}
	return best
}
