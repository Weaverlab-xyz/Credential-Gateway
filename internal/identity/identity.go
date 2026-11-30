// Package identity maps an incoming request to configured callers.
package identity

import (
	"net"
	"net/http"

	"github.com/Weaverlab-xyz/Credential-Gateway/internal/config"
)

// Match returns the names of all callers whose configured identifiers all match. appID comes
// from the CCP query string (empty for the proxy). Source IP uses RemoteAddr
// only; X-Forwarded-For is deliberately ignored because it is spoofable.
func Match(callers []config.Caller, r *http.Request, appID string) []string {
	var cn string
	if r.TLS != nil && len(r.TLS.VerifiedChains) > 0 && len(r.TLS.PeerCertificates) > 0 {
		cn = r.TLS.PeerCertificates[0].Subject.CommonName
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	ip := net.ParseIP(host)

	var out []string
	for i := range callers {
		c := &callers[i]
		// Every identifier configured on the caller must match (AND), so an
		// AppID alone, which is only a label, can be hardened with CIDR/cert.
		ok := true
		if c.CertCN != "" {
			ok = ok && cn == c.CertCN
		}
		if c.AppID != "" {
			ok = ok && appID == c.AppID
		}
		if len(c.Nets()) > 0 {
			in := false
			for _, n := range c.Nets() {
				if ip != nil && n.Contains(ip) {
					in = true
				}
			}
			ok = ok && in
		}
		if ok {
			out = append(out, c.Name)
		}
	}
	return out
}

// Allowed reports whether any matched caller is in the allowed list. An empty
// allowed list means nobody (default deny).
func Allowed(matched, allowed []string) (string, bool) {
	for _, m := range matched {
		for _, a := range allowed {
			if m == a {
				return m, true
			}
		}
	}
	return "", false
}
