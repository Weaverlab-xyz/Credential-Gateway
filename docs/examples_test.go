// Package docs_test keeps the YAML examples in the documentation honest: every connector and
// config example must decode, strictly, into the gateway's real types, so a renamed or misspelled
// setting cannot linger in a guide.
package docs_test

import (
	"bytes"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/Weaverlab-xyz/Credential-Gateway/internal/config"
	"github.com/Weaverlab-xyz/Credential-Gateway/internal/connector"
)

var block = regexp.MustCompile("(?s)```yaml\n(.*?)```")

func strict(b []byte, v any) error {
	d := yaml.NewDecoder(bytes.NewReader(b))
	d.KnownFields(true)
	return d.Decode(v)
}

func TestYAMLExamplesDecodeIntoTheRealTypes(t *testing.T) {
	files, _ := filepath.Glob("*.md")
	files = append(files, filepath.Join("..", "README.md"))
	checked := 0
	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range block.FindAllSubmatch(raw, -1) {
			if strings.Contains(string(m[1]), "...") {
				continue // an elision: not meant to parse as it stands
			}
			var top map[string]any
			if err := yaml.Unmarshal(m[1], &top); err != nil {
				t.Errorf("%s: this YAML example does not parse: %v\n%s", f, err, m[1])
				continue
			}
			has := func(keys ...string) bool {
				for _, k := range keys {
					if _, ok := top[k]; ok {
						return true
					}
				}
				return false
			}
			switch {
			case has("replicaCount", "safes", "secretMounts", "connectors", "gateway", "workloadIdentity"):
				continue // Helm values, checked by the chart's own tests
			case has("match") && has("inject"):
				var c connector.Connector
				if err := strict(m[1], &c); err != nil {
					t.Errorf("%s: a connector example does not match the connector type: %v\n%s", f, err, m[1])
				}
				checked++
			case has("callers", "ccp", "admin", "audit_sinks", "providers", "ccp_accounts", "trusted_proxies", "audit_headers", "proxy", "ops"):
				var c config.Config
				if err := strict(m[1], &c); err != nil {
					t.Errorf("%s: a config example does not match the config type: %v\n%s", f, err, m[1])
				}
				checked++
			}
		}
	}
	if checked < 10 {
		t.Fatalf("expected to check the documentation's examples, checked only %d", checked)
	}
}
