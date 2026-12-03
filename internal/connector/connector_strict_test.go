package connector

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoadRefusesAnUnknownConnectorField(t *testing.T) {
	dir := t.TempDir()
	body := "name: x\nmatch: {host: api.example.com}\nprovider: p\nref: {path: a}\ninject: {type: bearer}\ncallers: [c]\nregoin: us-east-1\n"
	if err := os.WriteFile(filepath.Join(dir, "x.yaml"), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := Load(dir)
	if err == nil || !strings.Contains(err.Error(), "regoin") {
		t.Fatalf("want the unknown field named, got %v", err)
	}
}
