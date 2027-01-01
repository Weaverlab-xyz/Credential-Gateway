package admin

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	_ "embed"
	"encoding/json"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"gopkg.in/yaml.v3"

	"github.com/Weaverlab-xyz/Credential-Gateway/internal/config"
	"github.com/Weaverlab-xyz/Credential-Gateway/internal/tlsutil"
	"github.com/Weaverlab-xyz/Credential-Gateway/internal/version"
)

//go:embed openapi.yaml
var openapiYAML []byte

type oauthEndpoints struct {
	auth, token string
	until       time.Time
}

// endpoints returns the authorization and token URLs the Swagger UI's Authorize dialog uses: the
// configured ones, else the issuer's discovery document, else the conventional /authorize and
// /token under the issuer. A failed discovery is retried after a minute.
func (s *Server) endpoints(cfg config.AdminAPIConfig) (authURL, tokenURL string) {
	authURL, tokenURL = cfg.AuthorizationURL, cfg.TokenURL
	if authURL != "" && tokenURL != "" {
		return authURL, tokenURL
	}
	s.oauthMu.Lock()
	defer s.oauthMu.Unlock()
	if s.oauthEP == nil || time.Now().After(s.oauthEP.until) {
		ep := &oauthEndpoints{until: time.Now().Add(time.Minute)}
		if a, t, ok := discover(cfg); ok {
			ep.auth, ep.token, ep.until = a, t, time.Now().Add(10*time.Minute)
		}
		s.oauthEP = ep
	}
	base := strings.TrimRight(cfg.Issuer, "/")
	pick := func(set, found, def string) string {
		switch {
		case set != "":
			return set
		case found != "":
			return found
		}
		return def
	}
	return pick(authURL, s.oauthEP.auth, base+"/authorize"), pick(tokenURL, s.oauthEP.token, base+"/token")
}

func discover(cfg config.AdminAPIConfig) (authURL, tokenURL string, ok bool) {
	tc := tlsutil.Apply(&tls.Config{MinVersion: tls.VersionTLS12})
	if cfg.CAFile != "" {
		pem, err := os.ReadFile(cfg.CAFile)
		if err != nil {
			return "", "", false
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return "", "", false
		}
		tc.RootCAs = pool
	}
	hc := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: tc}}
	ctx, cancel := context.WithTimeout(oidc.ClientContext(context.Background(), hc), 6*time.Second)
	defer cancel()
	p, err := oidc.NewProvider(ctx, cfg.Issuer)
	if err != nil {
		return "", "", false
	}
	ep := p.Endpoint()
	return ep.AuthURL, ep.TokenURL, true
}

// openAPI serves the OpenAPI document. It is public (it describes the API, it does not use it) and
// is filled in for this gateway: the configured scope names, and the OAuth flows when admin.api is
// configured. Without admin.api the document describes the console-session login only.
func (s *Server) openAPI(w http.ResponseWriter, _ *http.Request) {
	doc, err := s.openAPIDoc()
	if err != nil {
		jerr(w, 500, "openapi: "+err.Error())
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-cache")
	_ = json.NewEncoder(w).Encode(doc)
}

// openAPIDoc builds the document for the current configuration.
func (s *Server) openAPIDoc() (map[string]any, error) {
	var doc map[string]any
	if err := yaml.Unmarshal(openapiYAML, &doc); err != nil {
		return nil, err
	}
	cfg := s.App.State().Cfg.Admin.API
	rd, wr, ap := cfg.Scopes()
	rename := map[string]string{"read": rd, "write": wr, "approve": ap}

	// scope placeholders in every operation's security requirement become the configured names;
	// without admin.api the oauth2 alternative is dropped (it would not work)
	paths, _ := doc["paths"].(map[string]any)
	for _, p := range paths {
		item, _ := p.(map[string]any)
		for _, op := range item {
			opm, ok := op.(map[string]any)
			if !ok {
				continue
			}
			sec, ok := opm["security"].([]any)
			if !ok {
				continue
			}
			var kept []any
			for _, req := range sec {
				rm, _ := req.(map[string]any)
				if scopes, has := rm["oauth2"].([]any); has {
					if !cfg.Enabled() {
						continue
					}
					for i, sc := range scopes {
						if name, ok := rename[sc.(string)]; ok {
							scopes[i] = name
						}
					}
				}
				kept = append(kept, req)
			}
			opm["security"] = kept
		}
	}

	comps := doc["components"].(map[string]any)
	schemes := comps["securitySchemes"].(map[string]any)
	if cfg.Enabled() {
		authURL, tokenURL := s.endpoints(cfg)
		scopes := map[string]any{
			rd: "Read the configuration, the audit log, the cache and the approval queue.",
			wr: "Change configuration, run tests, clear the cache, revoke a caller's secrets (also allows read).",
			ap: "Approve, deny and revoke human approvals.",
		}
		schemes["oauth2"] = map[string]any{
			"type":        "oauth2",
			"description": "An access token (a signed JWT) from " + cfg.Issuer + " for the audience " + cfg.Audience + ". Machine clients use the client credentials flow; people use the authorization code flow with PKCE.",
			"flows": map[string]any{
				"authorizationCode": map[string]any{"authorizationUrl": authURL, "tokenUrl": tokenURL, "scopes": scopes},
				"clientCredentials": map[string]any{"tokenUrl": tokenURL, "scopes": scopes},
			},
		}
	}
	info := doc["info"].(map[string]any)
	info["x-gateway-version"] = version.Info()
	if cfg.SwaggerClientID != "" {
		doc["x-swagger-client-id"] = cfg.SwaggerClientID
	}
	return doc, nil
}
