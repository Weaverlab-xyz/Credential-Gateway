// Package deviceagent is the client side of "a proven device and a signed-in person": a local (stdio) MCP server
// that relays an MCP client's messages to the gateway's reverse proxy over mutual TLS with the device's
// X.509-SVID, carrying an access token from the person's own OIDC sign-in. It makes no access decisions: the
// gateway checks both proofs. See docs/design/device-agent.md.
package deviceagent

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net/http"
	"sync/atomic"
	"time"

	"github.com/spiffe/go-spiffe/v2/spiffeid"
	"github.com/spiffe/go-spiffe/v2/spiffetls/tlsconfig"
	"github.com/spiffe/go-spiffe/v2/workloadapi"
)

// svidWait is how long to wait for the first SVID: an agent that has no entry for this program never sends one.
var svidWait = 15 * time.Second

// Device is this computer's SPIFFE identity, kept current by the local SPIRE agent. It is an http.RoundTripper that
// presents the SVID on every connection. The private key stays in memory.
type Device struct {
	src  *workloadapi.X509Source
	mk   func() *http.Transport
	cur  atomic.Pointer[http.Transport]
	stop context.CancelFunc
}

// NewDevice connects to the SPIFFE Workload API at addr. The gateway is verified by its SPIFFE ID when gatewayID is
// set, otherwise as an ordinary TLS server against roots (nil = the system's).
func NewDevice(ctx context.Context, addr, gatewayID string, roots *x509.CertPool) (*Device, error) {
	var gw spiffeid.ID
	if gatewayID != "" {
		var err error
		if gw, err = spiffeid.FromString(gatewayID); err != nil {
			return nil, fmt.Errorf("the gateway's SPIFFE ID: %w", err)
		}
	}
	first, cancel := context.WithTimeout(ctx, svidWait)
	defer cancel()
	src, err := workloadapi.NewX509Source(first, workloadapi.WithClientOptions(workloadapi.WithAddr(addr)))
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) || errors.Is(first.Err(), context.DeadlineExceeded) {
			err = errors.New("no SVID arrived: is the SPIRE agent running, and does a registration entry match this program?")
		}
		return nil, fmt.Errorf("the device's identity from %s: %w", addr, err)
	}
	d := &Device{src: src}
	d.mk = func() *http.Transport {
		var tc *tls.Config
		if gatewayID != "" {
			tc = tlsconfig.MTLSClientConfig(src, src, tlsconfig.AuthorizeID(gw))
		} else {
			tc = tlsconfig.MTLSWebClientConfig(src, roots)
		}
		return &http.Transport{Proxy: http.ProxyFromEnvironment, TLSClientConfig: tc, ForceAttemptHTTP2: true,
			TLSHandshakeTimeout: 10 * time.Second, IdleConnTimeout: 90 * time.Second}
	}
	d.cur.Store(d.mk())
	var watch context.Context
	watch, d.stop = context.WithCancel(ctx)
	go d.follow(watch)
	return d, nil
}

// follow starts new connections whenever the SVID is renewed. The gateway judges a connection by the certificate it
// was opened with, so one kept in use past that certificate's end would start to be refused.
func (d *Device) follow(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-d.src.Updated():
			d.cur.Swap(d.mk()).CloseIdleConnections()
		}
	}
}

// RoundTrip sends a request with the current SVID.
func (d *Device) RoundTrip(r *http.Request) (*http.Response, error) { return d.cur.Load().RoundTrip(r) }

// Identity is the device's SPIFFE ID and when its current SVID ends.
func (d *Device) Identity() (id string, until time.Time, err error) {
	s, err := d.src.GetX509SVID()
	if err != nil {
		return "", time.Time{}, err
	}
	return s.ID.String(), s.Certificates[0].NotAfter, nil
}

// Close stops following the Workload API.
func (d *Device) Close() {
	d.stop()
	_ = d.src.Close()
	d.cur.Load().CloseIdleConnections()
}
