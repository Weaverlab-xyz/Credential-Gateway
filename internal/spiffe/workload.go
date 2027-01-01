package spiffe

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"errors"
	"fmt"
	"sort"
	"sync/atomic"
	"time"

	"github.com/spiffe/go-spiffe/v2/bundle/jwtbundle"
	"github.com/spiffe/go-spiffe/v2/bundle/x509bundle"
	"github.com/spiffe/go-spiffe/v2/spiffeid"
	"github.com/spiffe/go-spiffe/v2/workloadapi"

	"github.com/Weaverlab-xyz/Credential-Gateway/internal/metrics"
)

// How long to wait before opening a Workload API watch again after it ended (the client already retries
// dropped streams itself; this covers a watch that gave up, such as an agent that issues this workload nothing).
var workloadRetry = 10 * time.Second

// workload follows a SPIFFE Workload API: the gateway's own X.509-SVID, the X.509 bundles of its own and
// federated trust domains, and the JWT bundles. The latest of each is kept in memory; the gateway holds no
// credential beyond what the agent hands out, and the private key never leaves memory.
type workload struct {
	addr string
	a    *Authority
	x509 atomic.Pointer[x509State]
	jwt  atomic.Pointer[jwtbundle.Set]
	fp   atomic.Value // string: fingerprint of the X.509 authorities last seen
}

type x509State struct {
	cert    *tls.Certificate
	id      spiffeid.ID
	expires time.Time
	bundles *x509bundle.Set
}

func (s *x509State) expired() bool { return !s.expires.IsZero() && time.Now().After(s.expires) }

func (a *Authority) startWorkload(ctx context.Context, addr string) {
	w := &workload{addr: addr, a: a}
	a.wl = w
	go w.run(ctx, "x509", func(ctx context.Context) error {
		return workloadapi.WatchX509Context(ctx, (*x509Watcher)(w), workloadapi.WithAddr(addr))
	})
	go w.run(ctx, "jwt", func(ctx context.Context) error {
		return workloadapi.WatchJWTBundles(ctx, (*jwtWatcher)(w), workloadapi.WithAddr(addr))
	})
}

func (w *workload) run(ctx context.Context, what string, watch func(context.Context) error) {
	for ctx.Err() == nil {
		if err := watch(ctx); err != nil && ctx.Err() == nil {
			w.a.logf("spiffe: workload API %s (%s) watch ended: %v", w.addr, what, err)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(workloadRetry):
		}
	}
}

type x509Watcher workload

func (x *x509Watcher) OnX509ContextUpdate(c *workloadapi.X509Context) {
	w := (*workload)(x)
	if len(c.SVIDs) == 0 {
		return
	}
	s := c.DefaultSVID()
	st := &x509State{id: s.ID, bundles: c.Bundles}
	if len(s.Certificates) > 0 {
		st.expires = s.Certificates[0].NotAfter
	}
	chain := make([][]byte, len(s.Certificates))
	for i, cert := range s.Certificates {
		chain[i] = cert.Raw
	}
	st.cert = &tls.Certificate{Certificate: chain, PrivateKey: s.PrivateKey, Leaf: s.Certificates[0]}
	first := w.x509.Load() == nil
	w.x509.Store(st)
	if first {
		w.a.logf("spiffe: received the gateway's SVID %s from the Workload API (expires %s)", s.ID, st.expires.UTC().Format(time.RFC3339))
	}
	if fp := fingerprint(c.Bundles); first || fp != w.fp.Load() {
		w.fp.Store(fp)
		w.a.gen.Add(1)
		metrics.Default.Inc("ccgateway_spiffe_bundle_updates_total", "source", "workload_api")
	}
}

func (x *x509Watcher) OnX509ContextWatchError(err error) {
	(*workload)(x).a.logf("spiffe: workload API %s: %v", (*workload)(x).addr, err)
}

type jwtWatcher workload

func (j *jwtWatcher) OnJWTBundlesUpdate(set *jwtbundle.Set) {
	w := (*workload)(j)
	w.jwt.Store(set)
	w.a.gen.Add(1)
}

func (j *jwtWatcher) OnJWTBundlesWatchError(err error) {
	(*workload)(j).a.logf("spiffe: workload API %s (JWT bundles): %v", (*workload)(j).addr, err)
}

// fingerprint identifies the set of X.509 authorities, so a rotation of an SVID alone is not counted as a
// bundle update.
func fingerprint(set *x509bundle.Set) string {
	var parts []string
	for _, b := range set.Bundles() {
		h := sha256.New()
		for _, c := range b.X509Authorities() {
			h.Write(c.Raw)
		}
		parts = append(parts, fmt.Sprintf("%s=%x", b.TrustDomain().Name(), h.Sum(nil)))
	}
	sort.Strings(parts)
	return fmt.Sprint(parts)
}

// ErrNoSVID is why a handshake fails before the agent has issued the gateway an SVID.
var ErrNoSVID = errors.New("the gateway has no SVID from the Workload API yet")

// Ready reports whether the gateway can serve: always when no Workload API is configured, otherwise once its
// first SVID has arrived. servesSVID says that a listener uses tls_spiffe: that listener refuses connections until
// then, and again when the SVID has expired without being renewed, so the gateway is not ready then either.
func Ready(servesSVID bool) bool {
	a := Current()
	if a == nil || a.wl == nil {
		return true
	}
	st := a.wl.x509.Load()
	return st != nil && (!servesSVID || !st.expired())
}

// ServerCertificate is a listener's tls.Config.GetCertificate for tls_spiffe: the gateway's current X.509-SVID.
// It looks the authority up at each handshake, so a configuration reload that replaces the authority is
// followed without rebuilding the listener. Without an SVID the handshake fails (fail closed).
func ServerCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	a := Current()
	if a == nil || a.wl == nil {
		return nil, ErrNoSVID
	}
	st := a.wl.x509.Load()
	if st == nil {
		return nil, ErrNoSVID
	}
	if st.expired() {
		return nil, fmt.Errorf("the gateway's SVID expired at %s and has not been renewed", st.expires.UTC().Format(time.RFC3339))
	}
	return st.cert, nil
}

// SelfID is the gateway's own SPIFFE ID once its SVID has arrived.
func (a *Authority) SelfID() (spiffeid.ID, bool) {
	if a == nil || a.wl == nil {
		return spiffeid.ID{}, false
	}
	st := a.wl.x509.Load()
	if st == nil {
		return spiffeid.ID{}, false
	}
	return st.id, true
}

func (a *Authority) workloadX509(td spiffeid.TrustDomain) (*x509bundle.Bundle, bool) {
	if a.wl == nil {
		return nil, false
	}
	st := a.wl.x509.Load()
	if st == nil {
		return nil, false
	}
	b, err := st.bundles.GetX509BundleForTrustDomain(td)
	return b, err == nil
}

func (a *Authority) workloadJWT(td spiffeid.TrustDomain) (*jwtbundle.Bundle, bool) {
	if a.wl == nil {
		return nil, false
	}
	set := a.wl.jwt.Load()
	if set == nil {
		return nil, false
	}
	b, err := set.GetJWTBundleForTrustDomain(td)
	return b, err == nil
}

func (a *Authority) workloadAuthorities(add func(*x509bundle.Bundle)) {
	if a.wl == nil {
		return
	}
	if st := a.wl.x509.Load(); st != nil {
		for _, b := range st.bundles.Bundles() {
			add(b)
		}
	}
}

func init() {
	metrics.Default.Describe("ccgateway_spiffe_bundle_updates_total", "Trust bundle updates received, by source (workload_api, endpoint, file).")
	metrics.Default.Gauge("ccgateway_spiffe_svid_expiry_timestamp_seconds", "Unix time at which the gateway's own X.509-SVID expires (absent until one arrives).", func() []metrics.Sample {
		a := Current()
		if a == nil || a.wl == nil {
			return nil
		}
		st := a.wl.x509.Load()
		if st == nil {
			return nil
		}
		return []metrics.Sample{{Value: float64(st.expires.Unix())}}
	})
}
