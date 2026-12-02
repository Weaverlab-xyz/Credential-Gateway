package identity

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	jose "github.com/go-jose/go-jose/v4"

	"github.com/Weaverlab-xyz/Credential-Gateway/internal/config"
)

var jwtAlgs = []string{"RS256", "RS384", "RS512", "ES256", "ES384", "PS256"}

// jwtResult is a verified token's claims.
type jwtResult struct {
	sub    string
	claims map[string]any
}

func verifierKey(j *config.JWTMatch) string {
	return strings.Join([]string{j.Issuer, j.Audience, j.JWKSURL, j.JWKSFile, j.CAFile}, "\x00")
}

// jwtResultFor verifies the presented token for j (once per request per issuer), returning its
// claims or nil.
func (m *Matcher) jwtResultFor(j *config.JWTMatch, p *presented) *jwtResult {
	// A static shared secret is not a JWT: do not trigger key fetches for it.
	if strings.Count(p.token, ".") != 2 {
		return nil
	}
	k := verifierKey(j)
	res, done := p.jwtDone[k]
	if !done {
		if jv := m.verifier[k]; jv != nil {
			res = jv.verify(p.token)
		}
		p.jwtDone[k] = res
	}
	return res
}

func subjectAndClaimsMatch(j *config.JWTMatch, res *jwtResult) bool {
	if len(j.Subject) > 0 || len(j.SubjectPrefix) > 0 {
		ok := false
		for _, s := range j.Subject {
			if res.sub == s {
				ok = true
			}
		}
		for _, pre := range j.SubjectPrefix {
			if pre != "" && strings.HasPrefix(res.sub, pre) {
				ok = true
			}
		}
		if !ok {
			return false
		}
	}
	if len(j.ActSubject) > 0 || len(j.ActSubjectPrefix) > 0 {
		chain := ActChain(res.claims)
		if len(chain) == 0 {
			return false // the token is not a delegation token
		}
		ok := false
		for _, s := range j.ActSubject {
			if chain[0] == s {
				ok = true
			}
		}
		for _, pre := range j.ActSubjectPrefix {
			if strings.HasPrefix(chain[0], pre) {
				ok = true
			}
		}
		if !ok {
			return false
		}
	}
	for k, want := range j.Claims {
		got, _ := res.claims[k].(string)
		if got == "" || got != want {
			return false
		}
	}
	return true
}

// maxActDepth bounds how deep a chain of delegation is read.
const maxActDepth = 5

// ActChain returns the "act" claim of a delegation token (RFC 8693) as a list of subjects, the
// outermost actor (the party presenting the token) first, then whoever it was itself acting for.
// A token with no act claim gives an empty list.
func ActChain(claims map[string]any) []string {
	var chain []string
	cur, _ := claims["act"].(map[string]any)
	for i := 0; cur != nil && i < maxActDepth; i++ {
		sub, _ := cur["sub"].(string)
		if sub == "" {
			break
		}
		chain = append(chain, Clean(sub, maxClaimLen))
		cur, _ = cur["act"].(map[string]any)
	}
	return chain
}

// jwtVerifier checks tokens from one issuer for one audience. It is created lazily so the gateway
// starts even when the issuer is briefly unreachable; failures are retried after a pause.
type jwtVerifier struct {
	cfg  config.JWTMatch
	logf func(string, ...any)

	mu    sync.Mutex
	v     *oidc.IDTokenVerifier
	retry time.Time
	failN int
}

func newJWTVerifier(cfg config.JWTMatch, logf func(string, ...any)) *jwtVerifier {
	return &jwtVerifier{cfg: cfg, logf: logf}
}

func (jv *jwtVerifier) get() (*oidc.IDTokenVerifier, error) {
	jv.mu.Lock()
	defer jv.mu.Unlock()
	if jv.v != nil {
		return jv.v, nil
	}
	if time.Now().Before(jv.retry) {
		return nil, fmt.Errorf("issuer %s not reachable yet", jv.cfg.Issuer)
	}
	v, err := jv.build()
	if err != nil {
		jv.failN++
		jv.retry = time.Now().Add(10 * time.Second)
		if jv.failN == 1 || jv.failN%30 == 0 {
			jv.logf("WARNING: identity tokens from %s cannot be verified yet: %v", jv.cfg.Issuer, err)
		}
		return nil, err
	}
	jv.v, jv.failN = v, 0
	return v, nil
}

func (jv *jwtVerifier) httpClient() (*http.Client, error) {
	tc := &tls.Config{MinVersion: tls.VersionTLS12}
	if jv.cfg.CAFile != "" {
		pem, err := os.ReadFile(jv.cfg.CAFile)
		if err != nil {
			return nil, err
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("jwt.ca_file %s has no certificates", jv.cfg.CAFile)
		}
		tc.RootCAs = pool
	}
	return &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{TLSClientConfig: tc, Proxy: nil}}, nil
}

func (jv *jwtVerifier) build() (*oidc.IDTokenVerifier, error) {
	hc, err := jv.httpClient()
	if err != nil {
		return nil, err
	}
	ctx := oidc.ClientContext(context.Background(), hc)
	oc := &oidc.Config{ClientID: jv.cfg.Audience, SupportedSigningAlgs: jwtAlgs}
	switch {
	case jv.cfg.JWKSFile != "":
		return oidc.NewVerifier(jv.cfg.Issuer, &fileKeySet{path: jv.cfg.JWKSFile}, oc), nil
	case jv.cfg.JWKSURL != "":
		return oidc.NewVerifier(jv.cfg.Issuer, oidc.NewRemoteKeySet(ctx, jv.cfg.JWKSURL), oc), nil
	default:
		p, err := oidc.NewProvider(ctx, jv.cfg.Issuer)
		if err != nil {
			return nil, err
		}
		return p.Verifier(oc), nil
	}
}

// verify returns the token's claims when it is correctly signed by the issuer, for this audience,
// and unexpired; otherwise nil.
func (jv *jwtVerifier) verify(raw string) *jwtResult {
	v, err := jv.get()
	if err != nil {
		return nil
	}
	hc, err := jv.httpClient()
	if err != nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(oidc.ClientContext(context.Background(), hc), 5*time.Second)
	defer cancel()
	tok, err := v.Verify(ctx, raw)
	if err != nil {
		return nil
	}
	var claims map[string]any
	if err := tok.Claims(&claims); err != nil {
		return nil
	}
	return &jwtResult{sub: tok.Subject, claims: claims}
}

// fileKeySet verifies against a JWKS file, re-read when it changes. For clusters whose issuer is
// not reachable from the gateway: export the key set (kubectl get --raw /openid/v1/jwks) into a
// ConfigMap or Secret and mount it.
type fileKeySet struct {
	path string

	mu    sync.Mutex
	mtime time.Time
	size  int64
	set   jose.JSONWebKeySet
}

func (f *fileKeySet) keys() ([]jose.JSONWebKey, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	fi, err := os.Stat(f.path)
	if err != nil {
		return nil, err
	}
	if !fi.ModTime().Equal(f.mtime) || fi.Size() != f.size || len(f.set.Keys) == 0 {
		b, err := os.ReadFile(f.path) //nolint:gosec // operator-supplied path
		if err != nil {
			return nil, err
		}
		var set jose.JSONWebKeySet
		if err := json.Unmarshal(b, &set); err != nil {
			return nil, fmt.Errorf("jwks_file %s: %w", f.path, err)
		}
		f.set, f.mtime, f.size = set, fi.ModTime(), fi.Size()
	}
	return f.set.Keys, nil
}

func (f *fileKeySet) VerifySignature(_ context.Context, raw string) ([]byte, error) {
	algs := make([]jose.SignatureAlgorithm, 0, len(jwtAlgs))
	for _, a := range jwtAlgs {
		algs = append(algs, jose.SignatureAlgorithm(a))
	}
	jws, err := jose.ParseSignedCompact(raw, algs)
	if err != nil {
		return nil, err
	}
	keys, err := f.keys()
	if err != nil {
		return nil, err
	}
	kid := ""
	if len(jws.Signatures) > 0 {
		kid = jws.Signatures[0].Header.KeyID
	}
	for _, k := range keys {
		if kid != "" && k.KeyID != kid {
			continue
		}
		if payload, err := jws.Verify(k.Key); err == nil {
			return payload, nil
		}
	}
	return nil, fmt.Errorf("no key in the key set verifies this token")
}
