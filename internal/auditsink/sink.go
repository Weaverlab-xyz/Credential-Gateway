// Package auditsink forwards audit records to log collectors (syslog, an HTTPS webhook such as
// Splunk HEC or a SIEM's ingest endpoint) as they are written.
//
// The audit file remains the record, with its hash chain. A sink is a best-effort copy of the same
// JSON lines, so a collector can verify the chain too. Delivery never slows or fails a request:
// records go into a bounded queue; when the collector is slow or down they wait, and when the
// queue is full the newest are dropped and counted.
package auditsink

import (
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Weaverlab-xyz/Credential-Gateway/internal/config"
	"github.com/Weaverlab-xyz/Credential-Gateway/internal/metrics"
)

// Sink receives audit lines. Send must never block.
type Sink interface {
	Send(line []byte)
	Close()
}

// errPermanent marks a delivery failure that retrying cannot fix (a rejected request): the batch is dropped.
var errPermanent = errors.New("permanent delivery failure")

func init() {
	metrics.Default.Describe("ccgateway_audit_sink_events_total", "Audit records handed to a sink, by sink and result: sent, dropped (queue full, or undeliverable).")
	metrics.Default.Gauge("ccgateway_audit_sink_queue", "Audit records waiting to be delivered, by sink.", func() []metrics.Sample {
		var out []metrics.Sample
		active.Range(func(k, v any) bool {
			out = append(out, metrics.Sample{Labels: map[string]string{"sink": k.(string)}, Value: float64(len(v.(*runner).q))})
			return true
		})
		return out
	})
}

// active lists the running sinks for the queue gauge.
var active sync.Map

// runner owns the queue and the delivery loop shared by every sink type.
type runner struct {
	name    string
	q       chan []byte
	batch   int
	every   time.Duration
	deliver func(lines [][]byte) error
	logf    func(string, ...any)

	closed  atomic.Bool
	done    chan struct{}
	wg      sync.WaitGroup
	lastLog atomic.Int64
}

func newRunner(name string, cfg config.AuditSink, deliver func([][]byte) error, logf func(string, ...any)) *runner {
	q := cfg.Queue
	if q == 0 {
		q = 10000
	}
	b := cfg.BatchSize
	if b == 0 {
		b = 100
	}
	r := &runner{name: name, q: make(chan []byte, q), batch: b, every: cfg.Interval(), deliver: deliver, logf: logf, done: make(chan struct{})}
	active.Store(name, r)
	r.wg.Add(1)
	go r.loop()
	return r
}

// Send queues a copy of line without ever blocking.
func (r *runner) Send(line []byte) {
	if r.closed.Load() {
		return
	}
	cp := make([]byte, len(line))
	copy(cp, line)
	select {
	case r.q <- cp:
	default:
		metrics.Default.Inc("ccgateway_audit_sink_events_total", "sink", r.name, "result", "dropped")
		r.warn("queue is full: dropping audit records for this sink")
	}
}

// warn logs at most once a minute so a long outage does not flood the gateway's own log.
func (r *runner) warn(format string, args ...any) {
	now := time.Now().UnixNano()
	if last := r.lastLog.Load(); now-last < int64(time.Minute) || !r.lastLog.CompareAndSwap(last, now) {
		return
	}
	r.logf("audit sink "+r.name+": "+format, args...)
}

const maxAttempts = 6

func (r *runner) loop() {
	defer r.wg.Done()
	tick := time.NewTicker(r.every)
	defer tick.Stop()
	var buf [][]byte
	flush := func() {
		for len(buf) > 0 {
			n := len(buf)
			if n > r.batch {
				n = r.batch
			}
			r.send(buf[:n])
			buf = buf[n:]
		}
		buf = nil
	}
	for {
		select {
		case line := <-r.q:
			buf = append(buf, line)
			if len(buf) >= r.batch {
				flush()
			}
		case <-tick.C:
			flush()
		case <-r.done:
			// drain what is queued, then a last delivery
			for {
				select {
				case line := <-r.q:
					buf = append(buf, line)
				default:
					flush()
					return
				}
			}
		}
	}
}

// send delivers one batch, retrying with backoff while the failure may pass.
func (r *runner) send(batch [][]byte) {
	delay := time.Second
	for attempt := 1; ; attempt++ {
		err := r.deliver(batch)
		if err == nil {
			metrics.Default.Add("ccgateway_audit_sink_events_total", int64(len(batch)), "sink", r.name, "result", "sent")
			return
		}
		if errors.Is(err, errPermanent) || attempt >= maxAttempts || r.closed.Load() {
			metrics.Default.Add("ccgateway_audit_sink_events_total", int64(len(batch)), "sink", r.name, "result", "dropped")
			r.warn("dropped %d audit record(s): %v", len(batch), err)
			return
		}
		r.warn("delivery failed, will retry: %v", err)
		select {
		case <-time.After(delay):
		case <-r.done:
			// shutting down: one more try below, without waiting
		}
		if delay < 30*time.Second {
			delay *= 2
		}
	}
}

// Close delivers what is queued (within a few seconds) and stops.
func (r *runner) Close() {
	if !r.closed.CompareAndSwap(false, true) {
		return
	}
	close(r.done)
	finished := make(chan struct{})
	go func() { r.wg.Wait(); close(finished) }()
	select {
	case <-finished:
	case <-time.After(5 * time.Second):
		r.logf("audit sink %s: gave up flushing at shutdown", r.name)
	}
	active.Delete(r.name)
}

// Multi fans a line out to several sinks.
type Multi []Sink

func (m Multi) Send(line []byte) {
	for _, s := range m {
		s.Send(line)
	}
}

func (m Multi) Close() {
	for _, s := range m {
		s.Close()
	}
}

// Open builds the configured sinks. It returns an empty Multi when none are configured.
func Open(cfgs []config.AuditSink, logf func(string, ...any)) (Multi, error) {
	if logf == nil {
		logf = func(string, ...any) {}
	}
	var out Multi
	for i, c := range cfgs {
		name := fmt.Sprintf("%s-%d", c.Type, i)
		var s Sink
		var err error
		switch c.Type {
		case "syslog":
			s, err = newSyslog(name, c, logf)
		case "webhook":
			s, err = newWebhook(name, c, logf)
		default:
			err = fmt.Errorf("unknown type %q", c.Type)
		}
		if err != nil {
			out.Close()
			return nil, fmt.Errorf("audit_sinks[%d]: %w", i, err)
		}
		out = append(out, s)
	}
	return out, nil
}
