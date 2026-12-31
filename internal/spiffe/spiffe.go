// Package spiffe verifies SPIFFE identities for callers: X.509-SVIDs presented as client certificates and
// JWT-SVIDs presented as bearer tokens. Trust bundles come from a SPIFFE bundle endpoint or a file and are kept
// current by background refreshes, so the gateway follows a SPIRE server's key rotation without a restart.
package spiffe

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/spiffe/go-spiffe/v2/bundle/jwtbundle"
	"github.com/spiffe/go-spiffe/v2/bundle/spiffebundle"
	"github.com/spiffe/go-spiffe/v2/bundle/x509bundle"
	"github.com/spiffe/go-spiffe/v2/federation"
	"github.com/spiffe/go-spiffe/v2/spiffeid"
	"github.com/spiffe/go-spiffe/v2/svid/jwtsvid"
	"github.com/spiffe/go-spiffe/v2/svid/x509svid"

	"github.com/Weaverlab-xyz/Credential-Gateway/internal/config"
	"github.com/Weaverlab-xyz/Credential-Gateway/internal/metrics"
)

// Refresh timing. Variables so tests can shorten them.
var (
	defaultRefresh = 5 * time.Minute  // when the bundle gives no refresh hint
	minRefresh     = 10 * time.Second // never poll faster than this
	retryAfter     = 30 * time.Second // after a failed fetch
	filePoll       = 5 * time.Second  // how often a bundle file is checked for changes
)

type domain struct {
	td         spiffeid.TrustDomain
	bundle     *spiffebundle.Bundle
	fetched    time.Time
	staleAfter time.Duration
	fromFile   bool
}

// Authority holds the trust bundles of the configured trust domains and verifies SVIDs against them.
type Authority struct {
	audience string
	logf     func(string, ...any)
	cancel   context.CancelFunc
	sig      string
	cfg      []config.SpiffeTrustDomain
	wl       *workload // the Workload API, when spiffe.workload_api is set

	mu  sync.RWMutex
	tds map[string]*domain
	gen atomic.Uint64

	cacheMu   sync.Mutex
	cache     map[[32]byte]cachedX509
	poolGen   uint64
	poolAt    time.Time
	poolExtra []byte
	pool      *x509.CertPool
}

type cachedX509 struct {
	id  spiffeid.ID
	exp time.Time
	gen uint64
	at  time.Time
}

var (
	curMu sync.Mutex
	cur   *Authority
)

// Configure returns the process's authority for cfg, starting one when the configuration is new or changed and
// stopping the one it replaces. It returns nil when cfg is not configured. The authority outlives any one
// request handler, so the listeners and the identity matcher share it.
func Configure(cfg *config.SpiffeConfig, logf func(string, ...any)) *Authority {
	curMu.Lock()
	defer curMu.Unlock()
	if !cfg.Configured() {
		if cur != nil {
			cur.Close()
			cur = nil
		}
		return nil
	}
	b, _ := json.Marshal(cfg)
	sig := string(b)
	if cur != nil && cur.sig == sig {
		return cur
	}
	if logf == nil {
		logf = func(string, ...any) {}
	}
	a := start(cfg, logf)
	a.sig = sig
	if cur != nil {
		cur.Close()
	}
	cur = a
	return a
}

// Current is the authority Configure last returned (nil when none).
func Current() *Authority {
	curMu.Lock()
	defer curMu.Unlock()
	return cur
}

// Reset stops the shared authority (for tests).
func Reset() {
	curMu.Lock()
	defer curMu.Unlock()
	if cur != nil {
		cur.Close()
		cur = nil
	}
}

func start(cfg *config.SpiffeConfig, logf func(string, ...any)) *Authority {
	ctx, cancel := context.WithCancel(context.Background())
	a := &Authority{cfg: cfg.TrustDomains, audience: cfg.Audience(), logf: logf, cancel: cancel, tds: map[string]*domain{}, cache: map[[32]byte]cachedX509{}}
	for _, t := range cfg.TrustDomains {
		td, _ := spiffeid.TrustDomainFromString(t.Name) // validated with the configuration
		d := &domain{td: td, staleAfter: t.StaleAfter()}
		a.tds[td.Name()] = d
		if t.BundleFile != "" {
			d.fromFile = true
			seen := a.loadFile(d, t.BundleFile, nil)
			go a.watchFile(ctx, d, t.BundleFile, seen)
		} else {
			go a.watchEndpoint(ctx, d, t)
		}
	}
	if cfg.WorkloadAPI != "" {
		a.startWorkload(ctx, cfg.WorkloadAPI)
	}
	return a
}

// Close stops the background refreshes.
func (a *Authority) Close() { a.cancel() }

func (a *Authority) set(d *domain, b *spiffebundle.Bundle) {
	a.mu.Lock()
	d.bundle, d.fetched = b, time.Now()
	a.mu.Unlock()
	a.gen.Add(1)
	src := "endpoint"
	if d.fromFile {
		src = "file"
	}
	metrics.Default.Inc("ccgateway_spiffe_bundle_updates_total", "source", src)
}

// loadFile reads a bundle file and uses it when its contents differ from seen (what was last read). It returns
// what it read, so that a bad file is reported once per change and not on every poll.
func (a *Authority) loadFile(d *domain, path string, seen []byte) []byte {
	raw, err := os.ReadFile(path)
	if err != nil {
		if seen == nil {
			a.logf("spiffe: trust domain %s: bundle file %s: %v", d.td.Name(), path, err)
			return []byte{} // reported once; the watcher picks the file up when it appears
		}
		return seen
	}
	if seen != nil && bytes.Equal(raw, seen) {
		return seen
	}
	b, err := spiffebundle.Parse(d.td, raw)
	if err != nil {
		a.logf("spiffe: trust domain %s: bundle file %s: %v", d.td.Name(), path, err)
		return raw
	}
	a.set(d, b)
	return raw
}

// watchFile reloads the bundle when the file's contents change. It compares contents, not the modification time
// and size: those miss a replacement made around the first load, or one that keeps both, and a missed rotation
// would leave retired keys trusted.
func (a *Authority) watchFile(ctx context.Context, d *domain, path string, seen []byte) {
	t := time.NewTicker(filePoll)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		seen = a.loadFile(d, path, seen)
	}
}

type watcher struct {
	a      *Authority
	d      *domain
	failed bool
}

func (w *watcher) NextRefresh(hint time.Duration) time.Duration {
	switch {
	case w.failed:
		return retryAfter
	case hint > 0 && hint < minRefresh:
		return minRefresh
	case hint > 0:
		return hint
	}
	return defaultRefresh
}

func (w *watcher) OnUpdate(b *spiffebundle.Bundle) {
	w.failed = false
	w.a.set(w.d, b)
}

func (w *watcher) OnError(err error) {
	w.failed = true
	w.a.logf("spiffe: trust domain %s: bundle refresh failed: %v", w.d.td.Name(), err)
}

func (a *Authority) watchEndpoint(ctx context.Context, d *domain, t config.SpiffeTrustDomain) {
	var opts []federation.FetchOption
	switch {
	case t.BootstrapBundle != "":
		boot, err := spiffebundle.Load(d.td, t.BootstrapBundle)
		if err != nil {
			a.logf("spiffe: trust domain %s: bootstrap bundle %s: %v", d.td.Name(), t.BootstrapBundle, err)
			return
		}
		id := spiffeid.RequireFromPath(d.td, "/spire/server")
		if t.EndpointID != "" {
			id, _ = spiffeid.FromString(t.EndpointID)
		}
		opts = append(opts, federation.WithSPIFFEAuth(boot.X509Bundle(), id))
	case t.CAFile != "":
		pem, err := os.ReadFile(t.CAFile)
		pool := x509.NewCertPool()
		if err != nil || !pool.AppendCertsFromPEM(pem) {
			a.logf("spiffe: trust domain %s: ca_file %s could not be read", d.td.Name(), t.CAFile)
			return
		}
		opts = append(opts, federation.WithWebPKIRoots(pool))
	}
	_ = federation.WatchBundle(ctx, d.td, t.BundleEndpoint, &watcher{a: a, d: d}, opts...)
}

// bundle returns the trust domain's bundle when it is present and not stale.
func (a *Authority) bundle(td spiffeid.TrustDomain) (*spiffebundle.Bundle, error) {
	a.mu.RLock()
	d := a.tds[td.Name()]
	var b *spiffebundle.Bundle
	var fetched time.Time
	var stale time.Duration
	if d != nil {
		b, fetched, stale = d.bundle, d.fetched, d.staleAfter
	}
	a.mu.RUnlock()
	switch {
	case d == nil:
		return nil, fmt.Errorf("trust domain %q is not configured", td.Name())
	case b == nil:
		return nil, fmt.Errorf("no bundle for trust domain %q yet", td.Name())
	case stale > 0 && time.Since(fetched) > stale:
		return nil, fmt.Errorf("the bundle for trust domain %q has not been refreshed for more than %s", td.Name(), stale)
	}
	return b, nil
}

// GetJWTBundleForTrustDomain makes the authority a jwtbundle.Source.
func (a *Authority) GetJWTBundleForTrustDomain(td spiffeid.TrustDomain) (*jwtbundle.Bundle, error) {
	b, err := a.bundle(td)
	if err != nil {
		if wb, ok := a.workloadJWT(td); ok {
			return wb, nil
		}
		return nil, err
	}
	return b.JWTBundle(), nil
}

// GetX509BundleForTrustDomain makes the authority an x509bundle.Source.
func (a *Authority) GetX509BundleForTrustDomain(td spiffeid.TrustDomain) (*x509bundle.Bundle, error) {
	b, err := a.bundle(td)
	if err != nil {
		if wb, ok := a.workloadX509(td); ok {
			return wb, nil
		}
		return nil, err
	}
	return b.X509Bundle(), nil
}

// VerifyJWT checks a JWT-SVID: its signature against the trust domain's current keys, the audience, the
// expiry, and that the subject is a SPIFFE ID in a configured trust domain. No iss claim is needed.
func (a *Authority) VerifyJWT(token string) (id spiffeid.ID, exp time.Time, err error) {
	s, err := jwtsvid.ParseAndValidate(token, a, []string{a.audience})
	if err != nil {
		return spiffeid.ID{}, time.Time{}, err
	}
	return s.ID, s.Expiry, nil
}

const verifyCacheTTL = 30 * time.Second

// VerifyX509 checks an X.509-SVID chain (leaf first) against the bundle of the trust domain in the leaf's
// SPIFFE ID, so a certificate from one trust domain cannot claim an identity in another. Results are cached
// briefly, keyed by the exact chain and the bundle generation, because a connection presents the same chain
// on every request.
func (a *Authority) VerifyX509(chain []*x509.Certificate) (spiffeid.ID, time.Time, error) {
	if len(chain) == 0 {
		return spiffeid.ID{}, time.Time{}, fmt.Errorf("no certificate")
	}
	h := sha256.New()
	for _, c := range chain {
		h.Write(c.Raw)
	}
	var key [32]byte
	copy(key[:], h.Sum(nil))
	gen := a.gen.Load()
	a.cacheMu.Lock()
	if c, ok := a.cache[key]; ok && c.gen == gen && time.Since(c.at) < verifyCacheTTL && time.Now().Before(c.exp) {
		a.cacheMu.Unlock()
		return c.id, c.exp, nil
	}
	a.cacheMu.Unlock()
	id, _, err := x509svid.Verify(chain, a)
	if err != nil {
		return spiffeid.ID{}, time.Time{}, err
	}
	exp := chain[0].NotAfter
	a.cacheMu.Lock()
	if len(a.cache) > 1024 {
		a.cache = map[[32]byte]cachedX509{}
	}
	a.cache[key] = cachedX509{id: id, exp: exp, gen: gen, at: time.Now()}
	a.cacheMu.Unlock()
	return id, exp, nil
}

// Knows reports whether id is in a configured trust domain.
func (a *Authority) Knows(id spiffeid.ID) bool {
	a.mu.RLock()
	_, ok := a.tds[id.TrustDomain().Name()]
	a.mu.RUnlock()
	if !ok {
		_, ok = a.workloadX509(id.TrustDomain())
	}
	return ok
}

// TrustedIfSpiffe reports whether a client certificate may be used by the name-based certificate rules
// (cert_uri and friends). A certificate with no SPIFFE ID, or one in a trust domain that is not configured, is
// left to the caller's own CA setup; one with a SPIFFE ID in a configured trust domain must verify against that
// trust domain's current bundle, so a certificate from one domain cannot claim an identity in another.
func (a *Authority) TrustedIfSpiffe(chain []*x509.Certificate) bool {
	if len(chain) == 0 {
		return true
	}
	for _, u := range chain[0].URIs {
		if u.Scheme != "spiffe" {
			continue
		}
		id, err := spiffeid.FromURI(u)
		if err != nil || !a.Knows(id) {
			continue
		}
		_, _, err = a.VerifyX509(chain)
		return err == nil
	}
	return true
}

// ClientCAs is a pool of the current X.509 authorities of every configured trust domain whose bundle is
// usable, plus any CA certificates in extraPEM (a listener's own client_ca), for a listener's client-certificate check. It is the coarse gate at the handshake: the identity layer
// then verifies a certificate against the bundle of its own trust domain.
func (a *Authority) ClientCAs(extraPEM []byte) *x509.CertPool {
	a.cacheMu.Lock()
	defer a.cacheMu.Unlock()
	gen := a.gen.Load()
	if a.pool != nil && a.poolGen == gen && time.Since(a.poolAt) < time.Minute && string(a.poolExtra) == string(extraPEM) {
		return a.pool
	}
	pool := x509.NewCertPool()
	if len(extraPEM) > 0 {
		pool.AppendCertsFromPEM(extraPEM)
	}
	a.mu.RLock()
	names := make([]string, 0, len(a.tds))
	for n := range a.tds {
		names = append(names, n)
	}
	a.mu.RUnlock()
	for _, n := range names {
		td, _ := spiffeid.TrustDomainFromString(n)
		b, err := a.bundle(td)
		if err != nil {
			continue
		}
		for _, c := range b.X509Authorities() {
			pool.AddCert(c)
		}
	}
	a.workloadAuthorities(func(b *x509bundle.Bundle) {
		for _, c := range b.X509Authorities() {
			pool.AddCert(c)
		}
	})
	a.pool, a.poolGen, a.poolAt, a.poolExtra = pool, gen, time.Now(), extraPEM
	return pool
}

func (a *Authority) cfgForTest() []config.SpiffeTrustDomain { return a.cfg }
