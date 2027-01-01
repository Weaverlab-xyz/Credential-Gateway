package config

import (
	"fmt"
	"strings"
	"time"

	"github.com/spiffe/go-spiffe/v2/spiffeid"
	"github.com/spiffe/go-spiffe/v2/workloadapi"
)

// SpiffeConfig lets the gateway verify SPIFFE identities (X.509-SVIDs and JWT-SVIDs) from the trust domains it
// lists, keeping their bundles current by itself. Callers then name a workload with a `spiffe` rule. See
// docs/spiffe.md.
type SpiffeConfig struct {
	// JWTAudience is the audience a JWT-SVID must carry to be accepted here (default "ccgateway").
	JWTAudience string `yaml:"jwt_audience,omitempty"`
	// WorkloadAPI is the address of a SPIFFE Workload API (a SPIRE agent), e.g. unix:///run/spire/agent.sock.
	// The gateway then gets its own X.509-SVID from it (listeners with tls_spiffe present it, rotated
	// automatically) and follows the live bundles of its own and federated trust domains, in addition to any
	// trust_domains listed below. There is no built-in default address: name it.
	WorkloadAPI  string              `yaml:"workload_api,omitempty"`
	TrustDomains []SpiffeTrustDomain `yaml:"trust_domains,omitempty"`
}

// SpiffeTrustDomain says where one trust domain's bundle comes from. Set exactly one of bundle_endpoint and
// bundle_file.
type SpiffeTrustDomain struct {
	Name string `yaml:"name"`
	// BundleEndpoint is the SPIFFE bundle endpoint URL (https). With bootstrap_bundle the endpoint is
	// authenticated by its SPIFFE ID (the https_spiffe profile); otherwise by a web certificate (https_web),
	// checked against ca_file or the system roots.
	BundleEndpoint  string `yaml:"bundle_endpoint,omitempty"`
	EndpointID      string `yaml:"endpoint_id,omitempty"`      // https_spiffe: the endpoint's SPIFFE ID (default spiffe://<name>/spire/server)
	BootstrapBundle string `yaml:"bootstrap_bundle,omitempty"` // https_spiffe: a bundle file used to authenticate the endpoint
	CAFile          string `yaml:"ca_file,omitempty"`          // https_web: roots for a private CA
	// BundleFile is a bundle (SPIFFE JWKS) in a file that something else keeps current: re-read when it changes.
	BundleFile string `yaml:"bundle_file,omitempty"`
	// MaxStale is how long a bundle fetched from the endpoint may go without a successful refresh before the
	// trust domain stops being trusted (default 24h; "off" never). A bundle from a file does not go stale.
	MaxStale string `yaml:"max_stale,omitempty"`
}

// SpiffeMatch is a caller rule by SPIFFE ID. It matches an X.509-SVID (client certificate) or a JWT-SVID
// (bearer token) of that workload, verified against the trust domain's current bundle.
type SpiffeMatch struct {
	ID       []string `yaml:"id,omitempty"`        // exact SPIFFE IDs
	IDPrefix []string `yaml:"id_prefix,omitempty"` // prefixes ending in "/", e.g. spiffe://example.org/ns/billing/
}

// Audience is the JWT-SVID audience to require.
func (s SpiffeConfig) Audience() string {
	if s.JWTAudience != "" {
		return s.JWTAudience
	}
	return "ccgateway"
}

// Configured reports whether any trust domain or a Workload API is set.
func (s *SpiffeConfig) Configured() bool {
	return s != nil && (len(s.TrustDomains) > 0 || s.WorkloadAPI != "")
}

// StaleAfter is how long a bundle may go without a refresh (0 = never expires).
func (t SpiffeTrustDomain) StaleAfter() time.Duration {
	if t.BundleEndpoint == "" || t.MaxStale == "off" {
		return 0
	}
	d, set, err := ParseCacheDuration(t.MaxStale)
	if err != nil || !set || d <= 0 {
		return 24 * time.Hour
	}
	return d
}

func (s *SpiffeConfig) validate() error {
	if s == nil {
		return nil
	}
	if s.WorkloadAPI != "" {
		if err := workloadapi.ValidateAddress(s.WorkloadAPI); err != nil {
			return fmt.Errorf("spiffe.workload_api %q: %w", s.WorkloadAPI, err)
		}
	}
	if len(s.TrustDomains) == 0 && s.WorkloadAPI == "" {
		return fmt.Errorf("spiffe needs workload_api or at least one trust_domains entry")
	}
	seen := map[string]bool{}
	for _, t := range s.TrustDomains {
		td, err := spiffeid.TrustDomainFromString(t.Name)
		if err != nil || strings.Contains(t.Name, "/") || strings.Contains(t.Name, ":") {
			return fmt.Errorf("spiffe.trust_domains: %q must be a trust domain name like example.org", t.Name)
		}
		if seen[td.Name()] {
			return fmt.Errorf("spiffe.trust_domains: %q is listed twice", t.Name)
		}
		seen[td.Name()] = true
		if (t.BundleEndpoint == "") == (t.BundleFile == "") {
			return fmt.Errorf("spiffe.trust_domains %s: set exactly one of bundle_endpoint and bundle_file", t.Name)
		}
		if t.BundleEndpoint != "" && !strings.HasPrefix(t.BundleEndpoint, "https://") {
			return fmt.Errorf("spiffe.trust_domains %s: bundle_endpoint must be an https URL", t.Name)
		}
		if t.BundleFile != "" && (t.EndpointID != "" || t.BootstrapBundle != "" || t.CAFile != "" || t.MaxStale != "") {
			return fmt.Errorf("spiffe.trust_domains %s: endpoint_id, bootstrap_bundle, ca_file and max_stale go with bundle_endpoint", t.Name)
		}
		if t.BootstrapBundle != "" && t.CAFile != "" {
			return fmt.Errorf("spiffe.trust_domains %s: use bootstrap_bundle (SPIFFE authentication) or ca_file (web certificate), not both", t.Name)
		}
		if t.EndpointID != "" {
			if t.BootstrapBundle == "" {
				return fmt.Errorf("spiffe.trust_domains %s: endpoint_id needs bootstrap_bundle", t.Name)
			}
			if _, err := spiffeid.FromString(t.EndpointID); err != nil {
				return fmt.Errorf("spiffe.trust_domains %s: endpoint_id: %w", t.Name, err)
			}
		}
		if t.MaxStale != "" && t.MaxStale != "off" {
			d, _, err := ParseCacheDuration(t.MaxStale)
			if err != nil || d < time.Minute {
				return fmt.Errorf("spiffe.trust_domains %s: max_stale must be a duration of at least 1m, or off", t.Name)
			}
		}
	}
	return nil
}

// validateSpiffeMatch checks a caller's spiffe rule against the configured trust domains.
func (s *SpiffeConfig) validateMatch(caller string, m *SpiffeMatch) error {
	if len(m.ID) == 0 && len(m.IDPrefix) == 0 {
		return fmt.Errorf("caller %q: spiffe needs id or id_prefix", caller)
	}
	if !s.Configured() {
		return fmt.Errorf("caller %q: spiffe needs the spiffe section (trust_domains) in the gateway configuration", caller)
	}
	known := map[string]bool{}
	for _, t := range s.TrustDomains {
		known[strings.ToLower(t.Name)] = true
	}
	// With a Workload API the trust domains (own and federated) are learned at run time, so any
	// well-formed trust domain is accepted here; an SVID from one the agent does not vouch for still fails.
	anyDomain := s.WorkloadAPI != ""
	for _, id := range m.ID {
		v, err := spiffeid.FromString(id)
		if err != nil {
			return fmt.Errorf("caller %q: spiffe.id %q: %w", caller, id, err)
		}
		if !anyDomain && !known[v.TrustDomain().Name()] {
			return fmt.Errorf("caller %q: spiffe.id %q is not in a configured trust domain", caller, id)
		}
	}
	for _, p := range m.IDPrefix {
		if !strings.HasSuffix(p, "/") {
			return fmt.Errorf("caller %q: spiffe.id_prefix %q must end in a slash (so spiffe://x/ns/a/ cannot match spiffe://x/ns/ab)", caller, p)
		}
		td, err := spiffeid.TrustDomainFromString(strings.SplitN(strings.TrimPrefix(p, "spiffe://"), "/", 2)[0])
		if !strings.HasPrefix(p, "spiffe://") || err != nil || (!anyDomain && !known[td.Name()]) {
			return fmt.Errorf("caller %q: spiffe.id_prefix %q must be spiffe://<configured trust domain>/…/", caller, p)
		}
	}
	return nil
}

// validateTLSSpiffe checks a listener that presents the gateway's own SVID instead of a certificate file.
func (s *SpiffeConfig) validateTLSSpiffe(listener string, tlsSpiffe bool, cert, key string, insecure bool) error {
	if !tlsSpiffe {
		return nil
	}
	switch {
	case s == nil || s.WorkloadAPI == "":
		return fmt.Errorf("%s.tls_spiffe needs spiffe.workload_api (the gateway's SVID comes from the Workload API)", listener)
	case cert != "" || key != "":
		return fmt.Errorf("%s.tls_spiffe replaces tls_cert and tls_key: set one or the other", listener)
	case insecure:
		return fmt.Errorf("%s.tls_spiffe and insecure_http cannot both be set", listener)
	}
	return nil
}
