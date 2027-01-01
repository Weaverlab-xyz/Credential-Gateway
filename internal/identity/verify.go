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
	for _, k := range []string{"scope", "scp"} {
		for _, s := range claimStrings(t.Claims, k) {
			out[s] = true
		}
	}
	return out
}

// claimStrings is the strings a claim holds: the string itself, or each string element of an array. For the
// scope claims (scope, scp) every string is also split on spaces, as providers send them either way. Other
// values (numbers, objects) and non-string array elements are ignored.
func claimStrings(claims map[string]any, key string) []string {
	scope := key == "scope" || key == "scp"
	var out []string
	add := func(s string) {
		if scope {
			out = append(out, strings.Fields(s)...)
		} else if s != "" {
			out = append(out, s)
		}
	}
	switch v := claims[key].(type) {
	case string:
		add(v)
	case []any:
		for _, e := range v {
			if s, ok := e.(string); ok {
				add(s)
			}
		}
	}
	return out
}

// claimHasAny reports whether the claim holds any of the wanted values (exact, case-sensitive).
func claimHasAny(claims map[string]any, key string, want []string) bool {
	for _, have := range claimStrings(claims, key) {
		for _, w := range want {
			if w != "" && have == w {
				return true
			}
		}
	}
	return false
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
