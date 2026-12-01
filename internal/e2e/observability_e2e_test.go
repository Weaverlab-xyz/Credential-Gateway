package e2e

import (
	"net/http"
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/Weaverlab-xyz/Credential-Gateway/internal/metrics"
)

func TestRequestIDAndTraceContextFollowTheRequest(t *testing.T) {
	r := newTunnelRigFor(t, false, anyone)
	const callerTrace = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"
	resp := proxyDo(t, r, "GET", "/key/x", map[string]string{"X-Request-Id": "order-42", "Traceparent": callerTrace, "Tracestate": "vendor=1"})
	resp.Body.Close()
	if resp.Header.Get("X-Request-Id") != "order-42" {
		t.Fatalf("the caller's request id should come back: %v", resp.Header)
	}
	h := <-r.seen
	if h.Get("X-Request-Id") != "order-42" {
		t.Fatalf("the destination should receive the request id: %v", h)
	}
	tp := h.Get("Traceparent")
	if !regexp.MustCompile(`^00-4bf92f3577b34da6a3ce929d0e0e4736-[0-9a-f]{16}-01$`).MatchString(tp) || tp == callerTrace {
		t.Fatalf("the destination should get the same trace with the gateway's own span: %q", tp)
	}
	if h.Get("Tracestate") != "vendor=1" {
		t.Fatalf("tracestate must pass through untouched: %v", h)
	}

	// no id, no trace: the gateway makes them, and the id is still returned to the caller
	resp = proxyDo(t, r, "GET", "/key/y", nil)
	resp.Body.Close()
	if id := resp.Header.Get("X-Request-Id"); len(id) != 32 {
		t.Fatalf("a request id should be generated: %q", id)
	}
	h = <-r.seen
	if !regexp.MustCompile(`^00-[0-9a-f]{32}-[0-9a-f]{16}-00$`).MatchString(h.Get("Traceparent")) {
		t.Fatalf("a new, not-sampled trace should start: %q", h.Get("Traceparent"))
	}

	// refusals carry the id too, so a caller can quote it
	resp = proxyDo(t, r, "GET", "/nothing-here-xyz", nil)
	resp.Body.Close()
	if resp.StatusCode == http.StatusOK || resp.Header.Get("X-Request-Id") == "" {
		t.Fatalf("a refused request still has an id: %d %v", resp.StatusCode, resp.Header)
	}
}

func TestMetricsCoverConnectorsLatencyAndDestinationStatus(t *testing.T) {
	r := newTunnelRigFor(t, false, anyone)
	before := metrics.Default.HistogramCount("ccgateway_request_duration_seconds", "endpoint", "proxy", "connector", "key")
	upBefore := metrics.Default.Value("ccgateway_upstream_responses_total", "connector", "key", "class", "2xx")
	resp := proxyDo(t, r, "GET", "/key/x", nil)
	resp.Body.Close()
	<-r.seen
	if got := metrics.Default.HistogramCount("ccgateway_request_duration_seconds", "endpoint", "proxy", "connector", "key"); got != before+1 {
		t.Fatalf("latency should be observed once per request: %d -> %d", before, got)
	}
	if got := metrics.Default.Value("ccgateway_upstream_responses_total", "connector", "key", "class", "2xx"); got != upBefore+1 {
		t.Fatalf("the destination's status class should be counted: %d -> %d", upBefore, got)
	}
	var b strings.Builder
	metrics.Default.Expose(&b)
	if !strings.Contains(b.String(), `ccgateway_inflight_requests{endpoint="proxy"} 0`) {
		t.Fatalf("nothing should be in flight afterwards:\n%s", b.String())
	}
}

func TestAuditEntriesCarryTheRequestAndTraceIDs(t *testing.T) {
	rg := setup(t)
	req, _ := http.NewRequest("GET", rg.ccp.URL+"/AIMWebService/api/Accounts?AppID=billing&Safe=Prod&Object=db", nil)
	req.Header.Set("X-Request-Id", "audit-check-1")
	req.Header.Set("Traceparent", "00-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-bbbbbbbbbbbbbbbb-01")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.Header.Get("X-Request-Id") != "audit-check-1" {
		t.Fatalf("CCP responses carry the request id: %v", resp.Header)
	}
	b, err := os.ReadFile(rg.log)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), `"request_id":"audit-check-1"`) || !strings.Contains(string(b), `"trace_id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"`) {
		t.Fatalf("the audit log should record both ids:\n%s", b)
	}
}
