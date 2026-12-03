package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoadRefusesAnUnknownSetting(t *testing.T) {
	dir := t.TempDir()
	// act_subject was removed: a caller that still sets it must not silently lose the restriction.
	body := "callers:\n  - name: a\n    jwt:\n      issuer: https://login.example.com\n      audience: x\n      subject_prefix: [\"agent:\"]\n      act_subject: [\"gw\"]\n"
	p := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := Load(p)
	if err == nil || !strings.Contains(err.Error(), "act_subject") {
		t.Fatalf("an unknown field must stop the load and be named, got %v", err)
	}
}

func TestDecodeStrictAcceptsAnEmptyDocumentAndKnownFields(t *testing.T) {
	var c Config
	if err := DecodeStrict(nil, &c); err != nil {
		t.Fatalf("empty: %v", err)
	}
	if err := DecodeStrict([]byte("fleet_size: 3\n"), &c); err != nil || c.FleetSize != 3 {
		t.Fatalf("known field: %v %d", err, c.FleetSize)
	}
	if err := DecodeStrict([]byte("fleet_sise: 3\n"), &c); err == nil {
		t.Fatal("a misspelled field must be refused")
	}
}
