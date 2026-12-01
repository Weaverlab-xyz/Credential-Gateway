package config

import (
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

const sample = `# Gateway config - managed by Ops
audit_file: ./audit.jsonl   # keep on the data disk

admin:
  listen: 127.0.0.1:9443    # admin network only
  token_env: CCGW_ADMIN_TOKEN

# Safes
providers:
  # Workload Credentials for services
  - name: wlc
    type: workloadcreds
    site_id: abc            # prod site
    token_env: WLC_PAT
  - name: ps
    type: passwordsafe
    base_url: https://ps.example.com
    api_key_env: PS_KEY     # registration key
    runas: svc

callers:
  - name: app          # billing
    cidrs: ["10.0.0.0/24"]
`

func load(t *testing.T, s string) *Config {
	var c Config
	if err := yaml.Unmarshal([]byte(s), &c); err != nil {
		t.Fatal(err)
	}
	return &c
}

func TestMergeKeepsCommentsAndUnrelatedKeys(t *testing.T) {
	c := load(t, sample)
	c.Providers[0].Options["site_id"] = "xyz" // edit a field
	out, err := MergeSections([]byte(sample), c)
	if err != nil {
		t.Fatal(err)
	}
	s := string(out)
	for _, want := range []string{"# Gateway config - managed by Ops", "# keep on the data disk", "# admin network only",
		"# Safes", "# Workload Credentials for services", "# registration key", "# billing", "site_id: xyz"} {
		if !strings.Contains(s, want) {
			t.Fatalf("missing %q in:\n%s", want, s)
		}
	}
	if strings.Contains(s, "site_id: abc") {
		t.Fatal("old value survived")
	}
	// Result still parses to the intended config.
	if got := load(t, s); got.Providers[0].Options["site_id"] != "xyz" || got.Admin.Listen != "127.0.0.1:9443" {
		t.Fatalf("round-trip mismatch: %+v", got)
	}
}

func TestMergeAddRemoveAndSwitchRef(t *testing.T) {
	c := load(t, sample)
	// remove provider ps, switch wlc token env -> file, add a caller and an account
	c.Providers = c.Providers[:1]
	delete(c.Providers[0].Options, "token_env")
	c.Providers[0].Options["token_file"] = "/run/secrets/wlc"
	c.Callers = append(c.Callers, Caller{Name: "ci", CIDRs: []string{"10.1.0.0/16"}})
	c.Accounts = []CCPAccount{{Safe: "Prod", Object: "db", Provider: "wlc", Ref: map[string]string{"path": "a/b"}, Callers: []string{"app"}}}
	out, err := MergeSections([]byte(sample), c)
	if err != nil {
		t.Fatal(err)
	}
	s := string(out)
	if strings.Contains(s, "passwordsafe") || strings.Contains(s, "token_env: WLC_PAT") {
		t.Fatalf("removed content survived:\n%s", s)
	}
	if !strings.Contains(s, "# Workload Credentials for services") || !strings.Contains(s, "# billing") {
		t.Fatalf("comments lost on retained items:\n%s", s)
	}
	got := load(t, s)
	if len(got.Callers) != 2 || len(got.Accounts) != 1 || got.Providers[0].Options["token_file"] != "/run/secrets/wlc" {
		t.Fatalf("content wrong: %+v", got)
	}
}

func TestMergeEmptyPrevAndClearedSection(t *testing.T) {
	c := load(t, sample)
	out, err := MergeSections(nil, c)
	if err != nil || !strings.Contains(string(out), "providers:") {
		t.Fatalf("empty prev: %v %s", err, out)
	}
	c.Callers = nil
	out, _ = MergeSections([]byte(sample), c)
	if strings.Contains(string(out), "callers:") {
		t.Fatalf("cleared section kept:\n%s", out)
	}
}

func TestMergeRefusesInvalidExistingFile(t *testing.T) {
	c := load(t, sample)
	// Found by fuzzing: duplicate keys parse as a node tree but cannot be re-encoded.
	if _, err := MergeSections([]byte("0: a\n0: b\n"), c); err == nil {
		t.Fatal("a file with duplicate keys must be rejected, not rewritten")
	}
	if _, err := MergeSections([]byte("providers: [unclosed\n"), c); err == nil {
		t.Fatal("malformed YAML must be rejected")
	}
}
