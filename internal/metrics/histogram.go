package metrics

import (
	"fmt"
	"io"
	"sort"
	"sync"
	"sync/atomic"
)

// DefaultBuckets suit request latencies in seconds.
var DefaultBuckets = []float64{0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, 30}

type series struct {
	labels map[string]string
	counts []uint64 // per bucket, not cumulative
	sum    float64
	n      uint64
}

type histFamily struct {
	help    string
	buckets []float64
	mu      sync.Mutex
	series  map[string]*series
}

func (r *Registry) histFam(name string) *histFamily {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.hists == nil {
		r.hists = map[string]*histFamily{}
	}
	h := r.hists[name]
	if h == nil {
		h = &histFamily{buckets: DefaultBuckets, series: map[string]*series{}}
		r.hists[name] = h
	}
	return h
}

// DescribeHistogram registers a histogram's help text.
func (r *Registry) DescribeHistogram(name, help string) {
	h := r.histFam(name)
	h.mu.Lock()
	h.help = help
	h.mu.Unlock()
}

// Observe records one value (for example a duration in seconds) in a histogram. labels is
// key, value, key, value... and must come from a bounded set (a connector name, an endpoint).
func (r *Registry) Observe(name string, v float64, labels ...string) {
	h := r.histFam(name)
	m := pairs(labels)
	key := render(m)
	h.mu.Lock()
	defer h.mu.Unlock()
	s := h.series[key]
	if s == nil {
		s = &series{labels: m, counts: make([]uint64, len(h.buckets))}
		h.series[key] = s
	}
	for i, ub := range h.buckets {
		if v <= ub {
			s.counts[i]++
			break
		}
	}
	s.sum += v
	s.n++
}

// HistogramCount returns how many values were observed for a label set (used by tests).
func (r *Registry) HistogramCount(name string, labels ...string) uint64 {
	r.mu.Lock()
	h := r.hists[name]
	r.mu.Unlock()
	if h == nil {
		return 0
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if s := h.series[render(pairs(labels))]; s != nil {
		return s.n
	}
	return 0
}

func withLE(m map[string]string, le string) string {
	c := make(map[string]string, len(m)+1)
	for k, v := range m {
		c[k] = v
	}
	c["le"] = le
	return render(c)
}

func (r *Registry) exposeHistograms(w io.Writer) {
	r.mu.Lock()
	names := make([]string, 0, len(r.hists))
	for n := range r.hists {
		names = append(names, n)
	}
	r.mu.Unlock()
	sort.Strings(names)
	for _, name := range names {
		r.mu.Lock()
		h := r.hists[name]
		r.mu.Unlock()
		h.mu.Lock()
		keys := make([]string, 0, len(h.series))
		for k := range h.series {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		if len(keys) == 0 {
			h.mu.Unlock()
			continue
		}
		if h.help != "" {
			fmt.Fprintf(w, "# HELP %s %s\n", name, escaper.Replace(h.help))
		}
		fmt.Fprintf(w, "# TYPE %s histogram\n", name)
		for _, k := range keys {
			s := h.series[k]
			var cum uint64
			for i, ub := range h.buckets {
				cum += s.counts[i]
				fmt.Fprintf(w, "%s_bucket%s %d\n", name, withLE(s.labels, formatFloat(ub)), cum)
			}
			fmt.Fprintf(w, "%s_bucket%s %d\n", name, withLE(s.labels, "+Inf"), s.n)
			fmt.Fprintf(w, "%s_sum%s %s\n", name, k, formatFloat(s.sum))
			fmt.Fprintf(w, "%s_count%s %d\n", name, k, s.n)
		}
		h.mu.Unlock()
	}
}

// DescribeGauge registers the help text of a gauge kept with AddGauge.
func (r *Registry) DescribeGauge(name, help string) {
	f := r.fam(name, help, "gauge")
	f.mu.Lock()
	f.help = help
	f.mu.Unlock()
}

// AddGauge adds delta to a gauge (use +1 and -1 around work in flight).
func (r *Registry) AddGauge(name string, delta int64, labels ...string) {
	f := r.fam(name, "", "gauge")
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
	c.Add(delta)
}
