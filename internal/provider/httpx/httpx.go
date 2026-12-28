// Package httpx holds small HTTP helpers shared by providers.
package httpx

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/Weaverlab-xyz/Credential-Gateway/internal/tlsutil"
)

// NewClient builds an HTTP client. caFile optionally adds a trusted CA bundle;
// insecure disables verification (lab use only).
func NewClient(caFile string, insecure bool) (*http.Client, error) {
	tc := tlsutil.Apply(&tls.Config{MinVersion: tls.VersionTLS12, InsecureSkipVerify: insecure}) //nolint:gosec
	if caFile != "" {
		pem, err := os.ReadFile(caFile)
		if err != nil {
			return nil, fmt.Errorf("read ca_file: %w", err)
		}
		pool, _ := x509.SystemCertPool()
		if pool == nil {
			pool = x509.NewCertPool()
		}
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("ca_file %s has no valid certificates", caFile)
		}
		tc.RootCAs = pool
	}
	return &http.Client{
		Timeout:       30 * time.Second,
		Transport:     &http.Transport{TLSClientConfig: tc, Proxy: nil},
		CheckRedirect: sameHostRedirect,
	}, nil
}

// sameHostRedirect lets a Safe redirect within its own host (a path fix, http to https) but never
// elsewhere and never from https down to http. These requests carry the gateway's own credentials in
// the body (a token request) or in headers, and a redirect must not be able to take them to another place.
// A refused redirect is returned to the caller as the 3xx response it is, which the provider reports as an error.
func sameHostRedirect(req *http.Request, via []*http.Request) error {
	if len(via) >= 3 {
		return http.ErrUseLastResponse
	}
	first := via[0].URL
	if !strings.EqualFold(req.URL.Host, first.Host) || (first.Scheme == "https" && req.URL.Scheme != "https") {
		return http.ErrUseLastResponse
	}
	return nil
}

// Secret reads a value from the config, falling back to an env var named by
// <key>_env or a file named by <key>_file. Keeps secrets out of config files.
func Secret(cfg map[string]any, key string) (string, error) {
	if v, ok := cfg[key].(string); ok && v != "" {
		return v, nil
	}
	if e, ok := cfg[key+"_env"].(string); ok && e != "" {
		if v := os.Getenv(e); v != "" {
			return v, nil
		}
		return "", fmt.Errorf("env var %s (for %s) is empty", e, key)
	}
	if f, ok := cfg[key+"_file"].(string); ok && f != "" {
		b, err := os.ReadFile(f)
		if err != nil {
			return "", fmt.Errorf("read %s: %w", key+"_file", err)
		}
		return string(trimNL(b)), nil
	}
	return "", fmt.Errorf("%s not configured (set %s, %s_env or %s_file)", key, key, key, key)
}

func trimNL(b []byte) []byte {
	for len(b) > 0 && (b[len(b)-1] == '\n' || b[len(b)-1] == '\r') {
		b = b[:len(b)-1]
	}
	return b
}
