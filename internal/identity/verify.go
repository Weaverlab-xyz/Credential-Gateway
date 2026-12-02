package identity

import (
	"strings"

	"github.com/Weaverlab-xyz/Credential-Gateway/internal/config"
)

// Token is a verified access token: signed by the issuer, for the audience, and unexpired.
type Token struct {
	Subject string
	Claims  map[string]any
}

// TokenVerifier verifies signed JWT access tokens from one issuer for one audience. It is used by
// the management API; callers use the same machinery through their jwt setting.
type TokenVerifier struct{ jv *jwtVerifier }

// NewTokenVerifier builds a verifier. Keys come from the issuer's discovery document unless
// cfg.JWKSURL or cfg.JWKSFile says otherwise; they are fetched when first needed, so the gateway
// starts even if the issuer is briefly unreachable.
func NewTokenVerifier(cfg config.JWTMatch, logf func(string, ...any)) *TokenVerifier {
	if logf == nil {
		logf = func(string, ...any) {}
	}
	return &TokenVerifier{jv: newJWTVerifier(cfg, logf)}
}

// Verify returns the token's claims when raw is a valid access token, otherwise nil, false.
func (v *TokenVerifier) Verify(raw string) (*Token, bool) {
	if strings.Count(raw, ".") != 2 {
		return nil, false
	}
	res := v.jv.verify(raw)
	if res == nil {
		return nil, false
	}
	return &Token{Subject: res.sub, Claims: res.claims}, true
}

// Scopes lists the OAuth scopes a token carries: the space-separated "scope" claim (RFC 8693 and
// RFC 9068), or the "scp" claim (a list or a space-separated string, as some providers send it).
func (t *Token) Scopes() map[string]bool {
	out := map[string]bool{}
	add := func(s string) {
		for _, f := range strings.Fields(s) {
			out[f] = true
		}
	}
	for _, k := range []string{"scope", "scp"} {
		switch v := t.Claims[k].(type) {
		case string:
			add(v)
		case []any:
			for _, e := range v {
				if s, ok := e.(string); ok {
					add(s)
				}
			}
		}
	}
	return out
}

// Client names the OAuth client the token was issued to, for the audit log: the "azp" claim, or
// "client_id", or empty.
func (t *Token) Client() string {
	for _, k := range []string{"azp", "client_id", "cid"} {
		if s, ok := t.Claims[k].(string); ok && s != "" {
			return Clean(s, 64)
		}
	}
	return ""
}
