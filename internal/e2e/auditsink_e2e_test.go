package e2e

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// The real binary forwards its audit records, chain fields included, to a configured collector.
func TestBinaryForwardsAuditRecordsToACollector(t *testing.T) {
	var mu sync.Mutex
	var got strings.Builder
	col := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		got.Write(b)
		mu.Unlock()
	}))
	defer col.Close()
	seen := func() string { mu.Lock(); defer mu.Unlock(); return got.String() }

	ccp, ops := freePort(t), freePort(t)
	extra := fmt.Sprintf("audit_sinks:\n  - {type: webhook, url: %q, flush_interval: 200ms}\n", col.URL)
	p := launch(t, baseCfg(ccp, ops, extra))
	opsURL := fmt.Sprintf("http://127.0.0.1:%d", ops)
	eventually(t, "the gateway to become ready", 20*time.Second, func() bool { c, _ := get(t, opsURL+"/readyz"); return c == 200 }, p)

	if c, _ := get(t, fmt.Sprintf("http://127.0.0.1:%d/AIMWebService/api/Accounts?AppID=x&Safe=a&Object=b", ccp)); c != 403 {
		t.Fatalf("expected a denied CCP request, got %d", c)
	}
	eventually(t, "the collector to receive the startup and the denial", 15*time.Second, func() bool {
		s := seen()
		return strings.Contains(s, `"kind":"startup"`) && strings.Contains(s, `"kind":"ccp"`) && strings.Contains(s, `"outcome":"denied"`)
	}, p)
	if !strings.Contains(seen(), `"hash":"`) || !strings.Contains(seen(), `"prev":"`) {
		t.Fatalf("forwarded records carry the hash chain so the collector can verify it:\n%s", seen())
	}
	for _, leak := range []string{"s3cret", "password"} {
		if strings.Contains(strings.ToLower(seen()), leak) {
			t.Fatalf("an audit record must never carry a credential (%q)", leak)
		}
	}
}
