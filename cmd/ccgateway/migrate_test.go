package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Weaverlab-xyz/Credential-Gateway/internal/migrate"
)

func TestRunMigrate(t *testing.T) {
	dir := t.TempDir()
	in := filepath.Join(dir, "inv.csv")
	if err := os.WriteFile(in, []byte(migrate.Template), 0o600); err != nil {
		t.Fatal(err)
	}
	var out, errb bytes.Buffer
	// the template has one unmapped account, so items need a decision: exit 2
	if code := runMigrate(&out, &errb, in, filepath.Join(dir, "o"), "", false, false); code != 2 {
		t.Fatalf("code %d, stderr %s", code, errb.String())
	}
	for _, f := range []string{"migration-callers-accounts.yaml", "migration-report.md"} {
		if _, err := os.Stat(filepath.Join(dir, "o", f)); err != nil {
			t.Fatal(err)
		}
	}
	if !strings.Contains(out.String(), "need a decision") {
		t.Fatalf("output: %s", out.String())
	}
}

func TestRunMigrateUsage(t *testing.T) {
	var out, errb bytes.Buffer
	if code := runMigrate(&out, &errb, "", ".", "", false, false); code != 1 {
		t.Fatalf("code %d", code)
	}
	out.Reset()
	if code := runMigrate(&out, &errb, "", ".", "", true, false); code != 0 || !strings.HasPrefix(out.String(), "app_id,") {
		t.Fatalf("template: code %d out %q", code, out.String())
	}
	if code := runMigrate(&out, &errb, filepath.Join(t.TempDir(), "missing.csv"), ".", "", false, false); code != 1 {
		t.Fatalf("missing file: code %d", code)
	}
}

func TestRunMigrateDoesNotOverwriteWithoutForce(t *testing.T) {
	dir := t.TempDir()
	in := filepath.Join(dir, "inv.csv")
	if err := os.WriteFile(in, []byte(migrate.Template), 0o600); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "o")
	var o, e bytes.Buffer
	if code := runMigrate(&o, &e, in, out, "", false, false); code != 2 {
		t.Fatalf("first run: %d %s", code, e.String())
	}
	if code := runMigrate(&o, &e, in, out, "", false, false); code != 1 || !strings.Contains(e.String(), "already exists") {
		t.Fatalf("second run must refuse: %d %s", code, e.String())
	}
	if code := runMigrate(&o, &e, in, out, "", false, true); code != 2 {
		t.Fatalf("with -force: %d", code)
	}
}
