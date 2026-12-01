package metrics_test

import (
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/Weaverlab-xyz/Credential-Gateway/internal/metrics"
)

func scrape(r *metrics.Registry) string {
	rec := httptest.NewRecorder()
	r.Handler().ServeHTTP(rec, httptest.NewRequest("GET", "/metrics", nil))
	return rec.Body.String()
}

func TestCountersAreRenderedInPrometheusFormat(t *testing.T) {
	r := metrics.New()
	r.Describe("ccgateway_requests_total", "Requests handled.")
	r.Inc("ccgateway_requests_total", "kind", "proxy", "outcome", "ok")
	r.Inc("ccgateway_requests_total", "kind", "proxy", "outcome", "ok")
	r.Inc("ccgateway_requests_total", "outcome", "denied", "kind", "ccp") // label order must not matter
	out := scrape(r)
	for _, want := range []string{
		"# HELP ccgateway_requests_total Requests handled.",
		"# TYPE ccgateway_requests_total counter",
		`ccgateway_requests_total{kind="proxy",outcome="ok"} 2`,
		`ccgateway_requests_total{kind="ccp",outcome="denied"} 1`,
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %q in:\n%s", want, out)
		}
	}
	if v := r.Value("ccgateway_requests_total", "kind", "proxy", "outcome", "ok"); v != 2 {
		t.Fatalf("Value = %d", v)
	}
	if v := r.Value("ccgateway_requests_total", "kind", "x"); v != 0 {
		t.Fatalf("an unseen series should read 0, got %d", v)
	}
}

func TestGaugesAreComputedOnScrape(t *testing.T) {
	r := metrics.New()
	n := 3.0
	r.Gauge("ccgateway_cache_entries", "Cached values.", func() []metrics.Sample {
		return []metrics.Sample{{Labels: map[string]string{"safe": "b"}, Value: n}, {Labels: map[string]string{"safe": "a"}, Value: 1.5}}
	})
	out := scrape(r)
	if !strings.Contains(out, "# TYPE ccgateway_cache_entries gauge") || !strings.Contains(out, `ccgateway_cache_entries{safe="a"} 1.5`) ||
		!strings.Contains(out, `ccgateway_cache_entries{safe="b"} 3`) {
		t.Fatalf("gauge output wrong:\n%s", out)
	}
	if strings.Index(out, `safe="a"`) > strings.Index(out, `safe="b"`) {
		t.Fatal("samples should be sorted so the output is stable")
	}
	n = 9
	if !strings.Contains(scrape(r), `ccgateway_cache_entries{safe="b"} 9`) {
		t.Fatal("a gauge must reflect its current value at each scrape")
	}
}

func TestLabelValuesAreEscaped(t *testing.T) {
	r := metrics.New()
	r.Inc("c", "name", "a\"b\\c\nd")
	out := scrape(r)
	if !strings.Contains(out, `c{name="a\"b\\c\nd"} 1`) {
		t.Fatalf("label value not escaped:\n%s", out)
	}
}

func TestEmptyFamiliesAreOmittedAndOutputIsStable(t *testing.T) {
	r := metrics.New()
	r.Describe("unused_total", "Never incremented.")
	r.Inc("b_total")
	r.Inc("a_total")
	out := scrape(r)
	if strings.Contains(out, "unused_total") {
		t.Fatal("a metric nobody incremented should not be emitted")
	}
	if strings.Index(out, "a_total") > strings.Index(out, "b_total") || scrape(r) != out {
		t.Fatalf("output should be sorted and stable:\n%s", out)
	}
}

func TestConcurrentIncrementsAreExact(t *testing.T) {
	r := metrics.New()
	var wg sync.WaitGroup
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 200; j++ {
				r.Inc("hits_total", "safe", "s")
			}
		}()
	}
	wg.Wait()
	if v := r.Value("hits_total", "safe", "s"); v != 10000 {
		t.Fatalf("lost increments: %d", v)
	}
}

func TestContentType(t *testing.T) {
	rec := httptest.NewRecorder()
	metrics.New().Handler().ServeHTTP(rec, httptest.NewRequest("GET", "/metrics", nil))
	if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/plain; version=0.0.4") {
		t.Fatalf("Prometheus expects its text format content type, got %q", ct)
	}
}

func TestHistogramIsCumulativeAndHasSumAndCount(t *testing.T) {
	r := metrics.New()
	r.DescribeHistogram("req_seconds", "Latency.")
	r.Observe("req_seconds", 0.02, "connector", "a")
	r.Observe("req_seconds", 0.3, "connector", "a")
	r.Observe("req_seconds", 100, "connector", "a") // beyond every bucket: only +Inf
	var b strings.Builder
	r.Expose(&b)
	out := b.String()
	for _, want := range []string{
		"# TYPE req_seconds histogram",
		`req_seconds_bucket{connector="a",le="0.025"} 1`,
		`req_seconds_bucket{connector="a",le="0.5"} 2`,
		`req_seconds_bucket{connector="a",le="30"} 2`,
		`req_seconds_bucket{connector="a",le="+Inf"} 3`,
		`req_seconds_count{connector="a"} 3`,
		`req_seconds_sum{connector="a"} 100.32`,
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %q in:\n%s", want, out)
		}
	}
	if r.HistogramCount("req_seconds", "connector", "a") != 3 {
		t.Fatal("HistogramCount")
	}
}

func TestInFlightGaugeGoesUpAndDown(t *testing.T) {
	r := metrics.New()
	r.DescribeGauge("inflight", "In flight.")
	r.AddGauge("inflight", 1, "endpoint", "proxy")
	r.AddGauge("inflight", 1, "endpoint", "proxy")
	r.AddGauge("inflight", -1, "endpoint", "proxy")
	var b strings.Builder
	r.Expose(&b)
	if !strings.Contains(b.String(), "# TYPE inflight gauge") || !strings.Contains(b.String(), `inflight{endpoint="proxy"} 1`) {
		t.Fatalf("%s", b.String())
	}
}
