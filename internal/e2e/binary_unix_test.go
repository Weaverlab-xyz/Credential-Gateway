//go:build unix

package e2e

import (
	"os"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/Weaverlab-xyz/Credential-Gateway/internal/audit"
)

func waitExit(t *testing.T, g *gateway) error {
	t.Helper()
	done := make(chan error, 1)
	go func() { done <- g.cmd.Wait() }()
	select {
	case err := <-done:
		return err
	case <-time.After(20 * time.Second):
		t.Fatalf("gateway did not exit; output:\n%s", g.out.String())
		return nil
	}
}

func TestBinaryStopsGracefullyOnSIGTERM(t *testing.T) {
	g := startGateway(t)
	if err := g.cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	if err := waitExit(t, g); err != nil {
		t.Fatalf("SIGTERM must exit cleanly (status 0), got %v; output:\n%s", err, g.out.String())
	}
	a := g.auditText(t)
	if !strings.Contains(a, `"kind":"shutdown"`) {
		t.Fatalf("no shutdown event recorded:\n%s", a)
	}
	if _, err := audit.Verify(g.dir + "/audit.jsonl"); err != nil {
		t.Fatalf("audit chain broken after shutdown: %v", err)
	}
}

func TestBinaryReloadsOnSIGHUPAndKeepsRunningOnBadConfig(t *testing.T) {
	g := startGateway(t)
	waitFor := func(substr string) bool {
		for i := 0; i < 100; i++ {
			if b, err := os.ReadFile(g.dir + "/audit.jsonl"); err == nil && strings.Contains(string(b), substr) {
				return true
			}
			time.Sleep(100 * time.Millisecond)
		}
		return false
	}

	if err := g.cmd.Process.Signal(syscall.SIGHUP); err != nil {
		t.Fatal(err)
	}
	if !waitFor(`"kind":"reload","outcome":"ok"`) {
		t.Fatalf("valid config was not reloaded; output:\n%s", g.out.String())
	}

	// A broken config must be rejected while the old one keeps serving.
	good, _ := os.ReadFile(g.cfgPath)
	if err := os.WriteFile(g.cfgPath, []byte("providers: [this is not valid\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := g.cmd.Process.Signal(syscall.SIGHUP); err != nil {
		t.Fatal(err)
	}
	if !waitFor(`"kind":"reload","outcome":"error"`) {
		t.Fatalf("bad config reload was not reported; output:\n%s", g.out.String())
	}
	if !g.waitHealthy(t) { // still serving
		t.Fatal("the gateway stopped serving")
	}
	_ = os.WriteFile(g.cfgPath, good, 0o600)
}
