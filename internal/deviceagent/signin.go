package deviceagent

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"slices"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

const signInTimeout = 5 * time.Minute

// SignIn gets access tokens for the person using this computer: authorization code with PKCE in their browser, then
// refreshes. Tokens are held in memory only. The agent signs in itself, instead of leaving it to the MCP client,
// because MCP clients must send the server's URL as the OAuth resource and Entra ID refuses one that is not the
// application's ID URI.
type SignIn struct {
	Issuer   string
	ClientID string // a public client: there is no secret
	Scopes   []string
	Open     func(url string) error // shows the sign-in page
	Logf     func(string, ...any)

	mu   sync.Mutex
	conf *oauth2.Config
	tok  *oauth2.Token
	got  time.Time
}

// Token returns a valid access token, signing in or refreshing when needed.
func (s *SignIn) Token(ctx context.Context) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.tok.Valid() {
		return s.tok.AccessToken, nil
	}
	if s.conf == nil {
		p, err := oidc.NewProvider(ctx, s.Issuer)
		if err != nil {
			return "", fmt.Errorf("the identity provider: %w", err)
		}
		ep := p.Endpoint()
		ep.AuthStyle = oauth2.AuthStyleInParams
		scopes := slices.Clone(s.Scopes)
		if !slices.Contains(scopes, oidc.ScopeOfflineAccess) {
			scopes = append(scopes, oidc.ScopeOfflineAccess)
		}
		s.conf = &oauth2.Config{ClientID: s.ClientID, Endpoint: ep, Scopes: scopes}
	}
	if s.tok != nil && s.tok.RefreshToken != "" {
		t, err := s.conf.TokenSource(ctx, &oauth2.Token{RefreshToken: s.tok.RefreshToken}).Token()
		if err == nil {
			s.tok, s.got = t, time.Now()
			return t.AccessToken, nil
		}
		var refused *oauth2.RetrieveError
		if !errors.As(err, &refused) {
			return "", fmt.Errorf("refreshing the sign-in: %w", err) // a network fault: keep the refresh token
		}
		s.Logf("the sign-in could not be refreshed (%s); signing in again", refused.ErrorCode)
	}
	t, err := s.browser(ctx)
	if err != nil {
		return "", fmt.Errorf("sign-in: %w", err)
	}
	s.tok, s.got = t, time.Now()
	return t.AccessToken, nil
}

// Rejected tells SignIn that the gateway answered 401 to tok. It reports whether another try could help: a token
// obtained moments ago would only be replaced by one like it, with a browser window each time.
func (s *SignIn) Rejected(tok string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.tok == nil || s.tok.AccessToken != tok {
		return true // already replaced
	}
	if time.Since(s.got) < time.Minute {
		return false
	}
	s.tok = &oauth2.Token{RefreshToken: s.tok.RefreshToken}
	return true
}

func (s *SignIn) browser(ctx context.Context) (*oauth2.Token, error) {
	ctx, cancel := context.WithTimeout(ctx, signInTimeout)
	defer cancel()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	conf := *s.conf
	conf.RedirectURL = fmt.Sprintf("http://localhost:%d", ln.Addr().(*net.TCPAddr).Port)
	state, verifier := rand.Text(), oauth2.GenerateVerifier()
	answers := make(chan url.Values, 1)
	srv := &http.Server{ReadHeaderTimeout: 5 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if r.URL.Path != "/" || subtle.ConstantTimeCompare([]byte(q.Get("state")), []byte(state)) != 1 {
			http.NotFound(w, r) // not the answer to this sign-in: keep waiting for the real one
			return
		}
		fmt.Fprintln(w, "Sign-in received. You can close this window and go back to your chat.")
		select {
		case answers <- q:
		default:
		}
	})}
	go func() { _ = srv.Serve(ln) }()
	defer func() {
		end, done := context.WithTimeout(context.WithoutCancel(ctx), time.Second)
		defer done()
		_ = srv.Shutdown(end) // lets the page above finish loading
	}()

	page := conf.AuthCodeURL(state, oauth2.S256ChallengeOption(verifier))
	if err := s.Open(page); err != nil {
		s.Logf("could not open a browser (%v)", err)
	}
	s.Logf("waiting for sign-in; if no browser opened, go to: %s", page)
	select {
	case <-ctx.Done():
		return nil, errors.New("not completed in time")
	case q := <-answers:
		if e := q.Get("error"); e != "" {
			return nil, fmt.Errorf("the identity provider refused: %s: %s", e, q.Get("error_description"))
		}
		return conf.Exchange(ctx, q.Get("code"), oauth2.VerifierOption(verifier))
	}
}
