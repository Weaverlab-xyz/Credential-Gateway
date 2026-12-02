//go:build unix

package e2e

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

// A long flush interval must not lose the last records: the shutdown record is delivered on exit.
func TestShutdownRecordReachesTheCollector(t *testing.T) {
	var mu sync.Mutex
	var got strings.Builder
	col := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		got.Write(b)
		mu.Unlock()
	}))
	defer col.Close()

	ccp, ops := freePort(t), freePort(t)
	p := launch(t, baseCfg(ccp, ops, fmt.Sprintf("audit_sinks:\n  - {type: webhook, url: %q, flush_interval: 1m}\n", col.URL)))
	opsURL := fmt.Sprintf("http://127.0.0.1:%d", ops)
	eventually(t, "the gateway to become ready", 20*time.Second, func() bool { c, _ := get(t, opsURL+"/readyz"); return c == 200 }, p)
	_ = p.cmd.Process.Signal(syscall.SIGTERM)
	select {
	case <-p.done:
	case <-time.After(20 * time.Second):
		t.Fatalf("the gateway did not stop\n%s", p.logs())
	}
	mu.Lock()
	defer mu.Unlock()
	if !strings.Contains(got.String(), `"kind":"shutdown"`) || !strings.Contains(got.String(), `"kind":"startup"`) {
		t.Fatalf("with a one-minute flush interval both records must still arrive, flushed on exit:\n%s\n%s", got.String(), p.logs())
	}
}
