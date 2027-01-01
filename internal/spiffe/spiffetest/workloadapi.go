package spiffetest

import (
	"crypto/x509"
	"net"
	"sync"
	"testing"

	"github.com/spiffe/go-spiffe/v2/proto/spiffe/workload"
	"google.golang.org/grpc"
)

// WorkloadAPI is a fake SPIFFE Workload API (a SPIRE agent): it serves one workload an X.509-SVID with the
// bundles of its trust domain and any federated ones, and pushes a new response to every open stream when
// Push is called, as an agent does when it rotates an SVID or a bundle. go-spiffe's own fake is internal to
// that module, so this is a small one for the calls the gateway makes (FetchX509SVID, FetchJWTBundles).
type WorkloadAPI struct {
	SVIDOpts []Opt // applied to every SVID that Push makes

	workload.UnimplementedSpiffeWorkloadAPIServer
	addr string
	srv  *grpc.Server

	mu   sync.Mutex
	x509 *workload.X509SVIDResponse
	jwt  *workload.JWTBundlesResponse
	subs map[chan struct{}]struct{}
}

// NewWorkloadAPI starts the fake on a loopback TCP port; Addr is its address for spiffe.workload_api.
func NewWorkloadAPI(t *testing.T) *WorkloadAPI {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	w := &WorkloadAPI{addr: "tcp://" + ln.Addr().String(), srv: grpc.NewServer(), subs: map[chan struct{}]struct{}{}}
	workload.RegisterSpiffeWorkloadAPIServer(w.srv, w)
	go func() { _ = w.srv.Serve(ln) }()
	t.Cleanup(w.srv.Stop)
	return w
}

// Addr is the address to put in spiffe.workload_api.
func (w *WorkloadAPI) Addr() string { return w.addr }

// Push makes the workload's X.509-SVID spiffe://<d.Name><path> (signed by d) with d's bundle and the
// bundles of federated, and the JWT bundles of all of them, and sends it to every open stream. It returns the
// issued certificate.
func (w *WorkloadAPI) Push(t *testing.T, d *Domain, path string, federated ...*Domain) *x509.Certificate {
	t.Helper()
	cert, key := d.SVID(t, path, w.SVIDOpts...)
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	r := &workload.X509SVIDResponse{
		Svids: []*workload.X509SVID{{
			SpiffeId: "spiffe://" + d.Name + path, X509Svid: cert.Raw, X509SvidKey: keyDER, Bundle: d.CA.Raw,
		}},
		FederatedBundles: map[string][]byte{},
	}
	j := &workload.JWTBundlesResponse{Bundles: map[string][]byte{"spiffe://" + d.Name: d.JWTBundleJSON(t)}}
	for _, f := range federated {
		r.FederatedBundles["spiffe://"+f.Name] = f.CA.Raw
		j.Bundles["spiffe://"+f.Name] = f.JWTBundleJSON(t)
	}
	w.mu.Lock()
	w.x509, w.jwt = r, j
	for c := range w.subs {
		select {
		case c <- struct{}{}:
		default:
		}
	}
	w.mu.Unlock()
	return cert
}

func (w *WorkloadAPI) FetchX509SVID(_ *workload.X509SVIDRequest, s grpc.ServerStreamingServer[workload.X509SVIDResponse]) error {
	return w.serve(s.Context().Done(), func() error {
		w.mu.Lock()
		r := w.x509
		w.mu.Unlock()
		if r == nil {
			return nil // nothing issued yet: the agent has not attested this workload
		}
		return s.Send(r)
	})
}

func (w *WorkloadAPI) FetchJWTBundles(_ *workload.JWTBundlesRequest, s grpc.ServerStreamingServer[workload.JWTBundlesResponse]) error {
	return w.serve(s.Context().Done(), func() error {
		w.mu.Lock()
		r := w.jwt
		w.mu.Unlock()
		if r == nil {
			return nil
		}
		return s.Send(r)
	})
}

// serve runs send once now and again on every Push, until the client goes away.
func (w *WorkloadAPI) serve(done <-chan struct{}, send func() error) error {
	c := make(chan struct{}, 1)
	w.mu.Lock()
	w.subs[c] = struct{}{}
	w.mu.Unlock()
	defer func() { w.mu.Lock(); delete(w.subs, c); w.mu.Unlock() }()
	if err := send(); err != nil {
		return err
	}
	for {
		select {
		case <-done:
			return nil
		case <-c:
			if err := send(); err != nil {
				return err
			}
		}
	}
}
