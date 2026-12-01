package app_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Weaverlab-xyz/Credential-Gateway/internal/app"
	"github.com/Weaverlab-xyz/Credential-Gateway/internal/audit"
	"github.com/Weaverlab-xyz/Credential-Gateway/internal/config"
	_ "github.com/Weaverlab-xyz/Credential-Gateway/internal/provider/workloadcreds"
)

// Approval needs a person at the console; a gateway that could never show one must not start
// pretending to enforce it.
func TestApprovalsNeedAWritableConsole(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "c.yaml"), []byte("name: c\nmatch: {host: api.example.com}\nprovider: wlc\nref: {path: a/b}\ninject: {type: bearer}\ncallers: [app]\napproval: {required: true}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	build := func(admin config.AdminConfig) error {
		cfg := &config.Config{
			Connectors: dir, Admin: admin,
			Callers:   []config.Caller{{Name: "app", CIDRs: []string{"10.0.0.0/8"}}},
			Providers: []config.ProviderConfig{{Name: "wlc", Type: "workloadcreds", Options: map[string]any{"site_id": "s", "token": "t"}}},
		}
		al, _ := audit.Open("")
		_, err := app.Build(cfg, al)
		return err
	}
	for name, a := range map[string]config.AdminConfig{
		"no console":        {},
		"read-only console": {Listen: "127.0.0.1:0", ReadOnly: true},
	} {
		if err := build(a); err == nil || !strings.Contains(err.Error(), "approval.required needs the web console") {
			t.Fatalf("%s: should refuse, got %v", name, err)
		}
	}
	if err := build(config.AdminConfig{Listen: "127.0.0.1:0"}); err != nil {
		t.Fatalf("a writable console is fine: %v", err)
	}
}
