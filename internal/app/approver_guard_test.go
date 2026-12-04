package app_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Weaverlab-xyz/Credential-Gateway/internal/app"
	"github.com/Weaverlab-xyz/Credential-Gateway/internal/audit"
	"github.com/Weaverlab-xyz/Credential-Gateway/internal/config"
)

// An external approver holds the approval itself, so the gateway needs no console for it: this is what
// makes approvals possible in a read-only deployment such as the Kubernetes chart.
func TestAnExternalApproverNeedsNoConsole(t *testing.T) {
	build := func(connector string, approvers ...config.Approver) error {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "c.yaml"), []byte(connector), 0o600); err != nil {
			t.Fatal(err)
		}
		cfg := &config.Config{
			Connectors: dir, Admin: config.AdminConfig{Listen: "127.0.0.1:0", ReadOnly: true}, Approvers: approvers,
			Callers:   []config.Caller{{Name: "app", CIDRs: []string{"10.0.0.0/8"}}},
			Providers: []config.ProviderConfig{{Name: "wlc", Type: "workloadcreds", Options: map[string]any{"site_id": "s", "token": "t"}}},
		}
		al, _ := audit.Open("")
		_, err := app.Build(cfg, al)
		return err
	}
	snow := config.Approver{Name: "snow", Type: "servicenow", URL: "https://example.service-now.com", Table: "change_request", TokenEnv: "SN_TOKEN"}
	body := func(approval string) string {
		return "name: c\nmatch: {host: api.example.com}\nprovider: wlc\nref: {path: a/b}\ninject: {type: bearer}\ncallers: [app]\napproval: " + approval + "\n"
	}
	if err := build(body("{required: true, approver: snow}"), snow); err != nil {
		t.Fatalf("a read-only console is fine with an external approver: %v", err)
	}
	if err := build(body("{required: true}"), snow); err == nil || !strings.Contains(err.Error(), "needs the web console") {
		t.Fatalf("built-in approval still needs the console: %v", err)
	}
	if err := build(body("{required: true, approver: nope}"), snow); err == nil || !strings.Contains(err.Error(), `"nope" is not in approvers`) {
		t.Fatalf("an unknown approver must be refused at start: %v", err)
	}
}
