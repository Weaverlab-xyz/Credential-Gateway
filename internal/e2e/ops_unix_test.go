//go:build unix

package e2e

import (
	"fmt"
	"strings"
	"syscall"
	"testing"
	"time"
)

// TestShutdownFlipsReadinessThenDrains is what Kubernetes relies on: after SIGTERM the pod
// reports not-ready (so the Service stops routing to it) while it keeps serving the requests
// already in flight, and only closes after shutdown_delay.
func TestShutdownFlipsReadinessThenDrains(t *testing.T) {
	ccp, ops := freePort(t), freePort(t)
	p := launch(t, baseCfg(ccp, ops, "shutdown_delay: 3s\n"))
	opsURL := fmt.Sprintf("http://127.0.0.1:%d", ops)
	ccpURL := fmt.Sprintf("http://127.0.0.1:%d/healthz", ccp)
	eventually(t, "the gateway to become ready", 20*time.Second, func() bool { c, _ := get(t, opsURL+"/readyz"); return c == 200 }, p)

	start := time.Now()
	if err := p.cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	eventually(t, "readiness to flip to not-ready", 2*time.Second, func() bool { c, _ := get(t, opsURL+"/readyz"); return c == 503 }, p)
	// ...while it is still serving real traffic during the drain
	if c, _ := get(t, ccpURL); c != 200 {
		t.Fatalf("the listener must keep serving during the drain delay, got %d", c)
	}
	if c, body := get(t, opsURL+"/healthz"); c != 200 || body != "ok" {
		t.Fatalf("liveness must stay up while draining (a failing liveness probe would kill the pod early): %d %q", c, body)
	}

	select {
	case <-p.done:
		if p.err != nil {
			t.Fatalf("a graceful stop must exit 0, got %v\n%s", p.err, p.logs())
		}
	case <-time.After(15 * time.Second):
		t.Fatalf("the gateway did not stop\n%s", p.logs())
	}
	if el := time.Since(start); el < 2800*time.Millisecond {
		t.Fatalf("it closed after %v, before the 3s drain delay", el)
	}
	if !strings.Contains(p.stderr.String(), "draining for 3s") {
		t.Fatalf("the drain should be logged:\n%s", p.logs())
	}
}

func TestWithNoShutdownDelayItStopsPromptly(t *testing.T) {
	ccp, ops := freePort(t), freePort(t)
	p := launch(t, baseCfg(ccp, ops, ""))
	eventually(t, "the gateway to become ready", 20*time.Second, func() bool {
		c, _ := get(t, fmt.Sprintf("http://127.0.0.1:%d/readyz", ops))
		return c == 200
	}, p)
	start := time.Now()
	_ = p.cmd.Process.Signal(syscall.SIGTERM)
	select {
	case <-p.done:
		if p.err != nil {
			t.Fatalf("exit: %v", p.err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("did not stop")
	}
	if time.Since(start) > 3*time.Second {
		t.Fatalf("with no shutdown_delay a stop should be quick, took %v", time.Since(start))
	}
}
