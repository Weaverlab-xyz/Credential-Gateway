package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Weaverlab-xyz/Credential-Gateway/internal/provider"
)

type pingable struct {
	name string
	err  error
}

func (p pingable) Name() string { return p.name }
func (p pingable) Type() string { return "checkfake" }
func (p pingable) Get(context.Context, provider.Ref) (*provider.Secret, error) {
	return nil, errors.New("check must never read a secret")
}
func (p pingable) Ping(context.Context) error { return p.err }

func init() {
	provider.Register("checkfake", func(name string, cfg map[string]any) (provider.Provider, error) {
		if v, _ := cfg["down"].(bool); v {
			return pingable{name, errors.New("401 unauthorized")}, nil
		}
		return pingable{name: name}, nil
	})
}

func writeCfg(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestCheckPassesAWorkingSetupWithoutReadingASecret(t *testing.T) {
	p := writeCfg(t, "providers:\n  - {name: good, type: checkfake}\ncallers: []\n")
	var out bytes.Buffer
	if code := runCheck(&out, p, false); code != 0 {
		t.Fatalf("exit %d\n%s", code, out.String())
	}
	if !strings.Contains(out.String(), "Safe good") || strings.Contains(out.String(), "FAIL") {
		t.Fatal(out.String())
	}
}

func TestCheckFailsOnAnUnreachableSafeAndOnABadConfig(t *testing.T) {
	var out bytes.Buffer
	p := writeCfg(t, "providers:\n  - {name: good, type: checkfake}\n  - {name: down, type: checkfake, down: true}\ncallers: []\n")
	if code := runCheck(&out, p, false); code != 1 || !strings.Contains(out.String(), "FAIL  Safe down") {
		t.Fatalf("a Safe that cannot be reached must fail the check (exit %d)\n%s", code, out.String())
	}
	out.Reset()
	if code := runCheck(&out, p, true); code != 0 || !strings.Contains(out.String(), "skipped") {
		t.Fatalf("-offline must not contact any Safe (exit %d)\n%s", code, out.String())
	}
	out.Reset()
	bad := writeCfg(t, "providers: []\nlog_format: xml\n")
	if code := runCheck(&out, bad, true); code != 1 || !strings.Contains(out.String(), "log_format") {
		t.Fatalf("an invalid setting must fail and be named (exit %d)\n%s", code, out.String())
	}
}
