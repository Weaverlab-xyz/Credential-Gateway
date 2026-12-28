package tlsutil

import (
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"testing"
)

func set(t *testing.T, v string) {
	t.Helper()
	if err := SetPolicy(v); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = SetPolicy("") })
}

func TestValidate(t *testing.T) {
	for _, ok := range []string{"", "default", "classical-only", "pq-required"} {
		if err := Validate(ok); err != nil {
			t.Fatalf("%q: %v", ok, err)
		}
	}
	if err := Validate("kyber"); err == nil {
		t.Fatal("unknown policy must be refused")
	}
	if err := SetPolicy("bogus"); err == nil {
		t.Fatal("SetPolicy must refuse an unknown policy")
	}
}

func TestApply(t *testing.T) {
	set(t, "")
	tc := Apply(&tls.Config{MinVersion: tls.VersionTLS12})
	if tc.CurvePreferences != nil || tc.MinVersion != tls.VersionTLS12 {
		t.Fatal("the default policy must not touch curves or MinVersion")
	}
	set(t, ClassicalOnly)
	tc = Apply(&tls.Config{MinVersion: tls.VersionTLS12})
	if len(tc.CurvePreferences) != 3 || tc.MinVersion != tls.VersionTLS12 {
		t.Fatalf("classical-only: %v", tc.CurvePreferences)
	}
	set(t, PQRequired)
	tc = Apply(&tls.Config{MinVersion: tls.VersionTLS12})
	if len(tc.CurvePreferences) != 1 || tc.CurvePreferences[0] != tls.X25519MLKEM768 || tc.MinVersion != tls.VersionTLS13 {
		t.Fatal("pq-required must offer only the hybrid and need TLS 1.3")
	}
}

// handshake runs a real TLS 1.2+ handshake between a server and a client built the way the gateway builds
// its own, and reports the key exchange that was negotiated.
func handshake(t *testing.T, serverPolicy, clientPolicy string) (tls.CurveID, error) {
	t.Helper()
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {}))
	set(t, serverPolicy)
	srv.TLS = Apply(&tls.Config{MinVersion: tls.VersionTLS12})
	srv.StartTLS()
	defer srv.Close()
	set(t, clientPolicy)
	cc := Apply(&tls.Config{MinVersion: tls.VersionTLS12})
	cc.RootCAs = srv.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs
	conn, err := tls.Dial("tcp", srv.Listener.Addr().String(), cc)
	if err != nil {
		return 0, err
	}
	defer func() { _ = conn.Close() }()
	return conn.ConnectionState().CurveID, nil
}

func TestHybridKeyExchangeIsNegotiatedByDefault(t *testing.T) {
	id, err := handshake(t, "", "")
	if err != nil {
		t.Fatal(err)
	}
	if id != tls.X25519MLKEM768 {
		t.Fatalf("default policy negotiated %v, want X25519MLKEM768: the toolchain no longer offers hybrid key exchange by default", id)
	}
}

func TestClassicalOnlyAvoidsTheHybrid(t *testing.T) {
	id, err := handshake(t, "", ClassicalOnly)
	if err != nil {
		t.Fatal(err)
	}
	if id == tls.X25519MLKEM768 {
		t.Fatal("classical-only must not negotiate the hybrid")
	}
}

func TestPQRequiredRefusesAClassicalPeer(t *testing.T) {
	if id, err := handshake(t, "", PQRequired); err != nil || id != tls.X25519MLKEM768 {
		t.Fatalf("pq-required against a hybrid-capable server: %v %v", id, err)
	}
	if _, err := handshake(t, ClassicalOnly, PQRequired); err == nil {
		t.Fatal("pq-required must fail against a peer that cannot do the hybrid")
	}
}
