// Package metrics is a small Prometheus text-format (v0.0.4) registry: counters, and gauges
// computed on scrape. It exists so the gateway can expose request, cache and rate-limit
// counters on the ops listener without a heavy dependency. Metrics describe behavior only:
// names, outcomes and counts. They never carry a secret, a credential value or a caller's
// identity, and label values are limited to configured names (a Safe, a connector).
package metrics

import (
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
)

// Sample is one labelled value of a gauge.
type Sample struct {
	Labels map[string]string
	Value  float64
}

type family struct {
	help, kind string
	gauge      func() []Sample
	mu         sync.Mutex
	counters   map[string]*atomic.Int64 // key = rendered label set
	labels     map[string]map[string]string
}

// Registry holds metric families. The zero value is not usable; call New.
type Registry struct {
	mu       sync.Mutex
	families map[string]*family
	hists    map[string]*histFamily
}

func New() *Registry { return &Registry{families: map[string]*family{}} }

// Default is the process-wide registry the gateway uses.
var Default = New()

func (r *Registry) fam(name, help, kind string) *family {
	r.mu.Lock()
	defer r.mu.Unlock()
	f := r.families[name]
	if f == nil {
		f = &family{help: help, kind: kind, counters: map[string]*atomic.Int64{}, labels: map[string]map[string]string{}}
		r.families[name] = f
	}
	return f
}

// Describe registers a counter's help text (so it appears in the output even at zero is NOT
// done: a counter appears once it has been incremented).
func (r *Registry) Describe(name, help string) { r.fam(name, help, "counter") }

// Inc adds 1 to a counter. labels is key, value, key, value...
func (r *Registry) Inc(name string, labels ...string) { r.Add(name, 1, labels...) }

// Add adds n to a counter.
func (r *Registry) Add(name string, n int64, labels ...string) {
	f := r.fam(name, "", "counter")
	m := pairs(labels)
	key := render(m)
	f.mu.Lock()
	c := f.counters[key]
	if c == nil {
		c = new(atomic.Int64)
		f.counters[key] = c
		f.labels[key] = m
	}
	f.mu.Unlock()
	c.Add(n)
}

// Gauge registers a gauge whose samples are computed each time the metrics are scraped.
func (r *Registry) Gauge(name, help string, fn func() []Sample) { r.fn(name, help, "gauge", fn) }

// CounterFunc registers a counter whose cumulative samples are computed at scrape time
// (for totals another component already keeps, such as the cache's).
func (r *Registry) CounterFunc(name, help string, fn func() []Sample) {
	r.fn(name, help, "counter", fn)
}

func (r *Registry) fn(name, help, kind string, fn func() []Sample) {
	f := r.fam(name, help, kind)
	f.mu.Lock()
	f.gauge, f.help = fn, help
	f.mu.Unlock()
}

// Value returns a counter's current value (0 if never incremented); used by tests.
func (r *Registry) Value(name string, labels ...string) int64 {
	r.mu.Lock()
	f := r.families[name]
	r.mu.Unlock()
	if f == nil {
		return 0
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if c := f.counters[render(pairs(labels))]; c != nil {
		return c.Load()
	}
	return 0
}

func pairs(kv []string) map[string]string {
	m := make(map[string]string, len(kv)/2)
	for i := 0; i+1 < len(kv); i += 2 {
		m[kv[i]] = kv[i+1]
	}
	return m
}

var escaper = strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`)

// render turns labels into the sorted {k="v",...} form, which doubles as a map key.
func render(m map[string]string) string {
	if len(m) == 0 {
		return ""
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b strings.Builder
	b.WriteByte('{')
	for i, k := range keys {
		if i > 0 {
			b.WriteByte(',')
		}
		fmt.Fprintf(&b, `%s="%s"`, k, escaper.Replace(m[k]))
	}
	b.WriteByte('}')
	return b.String()
}

// Expose writes the exposition text.
func (r *Registry) Expose(w io.Writer) {
	r.mu.Lock()
	names := make([]string, 0, len(r.families))
	for n := range r.families {
		names = append(names, n)
	}
	r.mu.Unlock()
	sort.Strings(names)
	for _, name := range names {
		r.mu.Lock()
		f := r.families[name]
		r.mu.Unlock()

		f.mu.Lock()
		gauge, help, kind := f.gauge, f.help, f.kind
		keys := make([]string, 0, len(f.counters))
		for k := range f.counters {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		vals := make([]int64, len(keys))
		for i, k := range keys {
			vals[i] = f.counters[k].Load()
		}
		f.mu.Unlock()

		var samples []Sample
		if gauge != nil {
			samples = gauge()
			sort.Slice(samples, func(i, j int) bool { return render(samples[i].Labels) < render(samples[j].Labels) })
		}
		if len(keys) == 0 && len(samples) == 0 {
			continue
		}
		if help != "" {
			fmt.Fprintf(w, "# HELP %s %s\n", name, escaper.Replace(help))
		}
		fmt.Fprintf(w, "# TYPE %s %s\n", name, kind)
		for i, k := range keys {
			fmt.Fprintf(w, "%s%s %d\n", name, k, vals[i])
		}
		for _, s := range samples {
			fmt.Fprintf(w, "%s%s %s\n", name, render(s.Labels), formatFloat(s.Value))
		}
	}
	r.exposeHistograms(w)
}

func formatFloat(v float64) string {
	if v == float64(int64(v)) {
		return fmt.Sprintf("%d", int64(v))
	}
	return fmt.Sprintf("%g", v)
}

// Handler serves the registry in Prometheus text format.
func (r *Registry) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		r.Expose(w)
	})
}
