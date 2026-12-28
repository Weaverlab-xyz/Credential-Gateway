// Package tlsutil holds the gateway's one TLS key-exchange policy, applied to every listener and
// every outbound connection. By default it changes nothing: Go's crypto/tls already offers the
// hybrid X25519MLKEM768 post-quantum key exchange on TLS 1.3, and the gateway must not pin curves
// in a way that would block it or its successors.
package tlsutil

import (
	"crypto/tls"
	"fmt"
	"sync/atomic"
)

const (
	// Default inherits Go's defaults (hybrid ML-KEM enabled on TLS 1.3). Recommended.
	Default = "default"
	// ClassicalOnly offers only X25519, P-256 and P-384: an escape hatch for a middlebox that
	// breaks on the larger ClientHello a hybrid key share produces.
	ClassicalOnly = "classical-only"
	// PQRequired offers only the X25519MLKEM768 hybrid and requires TLS 1.3, so a peer that
	// cannot do it fails to connect.
	PQRequired = "pq-required"
)

var policy atomic.Value // string

// Validate reports whether v is a known key_exchange value ("" means default).
func Validate(v string) error {
	switch v {
	case "", Default, ClassicalOnly, PQRequired:
		return nil
	}
	return fmt.Errorf("tls.key_exchange must be %s, %s or %s", Default, ClassicalOnly, PQRequired)
}

// SetPolicy sets the process-wide policy. Call it once at startup, before any listener or client
// is built; a change needs a restart.
func SetPolicy(v string) error {
	if err := Validate(v); err != nil {
		return err
	}
	policy.Store(v)
	return nil
}

// Policy returns the active policy name.
func Policy() string {
	if v, _ := policy.Load().(string); v != "" {
		return v
	}
	return Default
}

// Apply adjusts tc for the active policy and returns it. Under the default policy tc is
// returned untouched.
func Apply(tc *tls.Config) *tls.Config {
	switch Policy() {
	case ClassicalOnly:
		tc.CurvePreferences = []tls.CurveID{tls.X25519, tls.CurveP256, tls.CurveP384}
	case PQRequired:
		tc.CurvePreferences = []tls.CurveID{tls.X25519MLKEM768}
		tc.MinVersion = tls.VersionTLS13
	}
	return tc
}
