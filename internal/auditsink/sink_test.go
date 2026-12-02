package auditsink

import (
	"bufio"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Weaverlab-xyz/Credential-Gateway/internal/config"
	"github.com/Weaverlab-xyz/Credential-Gateway/internal/metrics"
)

const line1 = `{"ts":"2026-12-02T10:00:00.123456789Z","kind":"ccp","outcome":"ok","caller":"agents","prev":"a","hash":"b"}`
const line2 = `{"ts":"2026-12-02T10:00:01Z","kind":"proxy","outcome":"denied","prev":"b","hash":"c"}`

type collector struct {
	srv    *httptest.Server
	mu     sync.Mutex
	bodies []string
	hdrs   []http.Header
	status atomic.Int32
	calls  atomic.Int32
}

func newCollector(t *testing.T, tls bool) *collector {
	t.Helper()
	c := &collector{}
	c.status.Store(200)
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c.calls.Add(1)
		b, _ := io.ReadAll(r.Body)
		if st := int(c.status.Load()); st != 200 {
			w.WriteHeader(st)
			return
		}
		c.mu.Lock()
		c.bodies = append(c.bodies, string(b))
		c.hdrs = append(c.hdrs, r.Header.Clone())
		c.mu.Unlock()
	})
	if tls {
		c.srv = httptest.NewTLSServer(h)
	} else {
		c.srv = httptest.NewServer(h)
	}
	t.Cleanup(c.srv.Close)
	return c
}

func (c *collector) got() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]string(nil), c.bodies...)
}

func eventually(t *testing.T, what string, cond func() bool) {
	t.Helper()
	for i := 0; i < 400; i++ {
		if cond() {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

func quiet(string, ...any) {}

func open(t *testing.T, c config.AuditSink) Sink {
	t.Helper()
	m, err := Open([]config.AuditSink{c}, quiet)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(m.Close)
	return m
}

func TestWebhookDeliversBatchesWithTheTokenFromTheEnvironment(t *testing.T) {
	col := newCollector(t, false)
	t.Setenv("T_SIEM", "tok-1")
	s := open(t, config.AuditSink{Type: "webhook", URL: col.srv.URL, Header: "Authorization", Prefix: "Splunk ", TokenEnv: "T_SIEM", BatchSize: 2, FlushInterval: "100ms"})
	s.Send([]byte(line1))
	s.Send([]byte(line2))
	eventually(t, "a delivery", func() bool { return len(col.got()) > 0 })
	if got := col.got()[0]; got != line1+"\n"+line2+"\n" {
		t.Fatalf("the body is the exact audit lines, newline-delimited: %q", got)
	}
	if h := col.hdrs[0]; h.Get("Authorization") != "Splunk tok-1" || h.Get("Content-Type") != "application/x-ndjson" {
		t.Fatalf("headers: %v", h)
	}
	// rotating the token needs no restart: it is read for every delivery
	t.Setenv("T_SIEM", "tok-2")
	s.Send([]byte(line1))
	eventually(t, "the second delivery", func() bool { return len(col.got()) > 1 })
	if col.hdrs[1].Get("Authorization") != "Splunk tok-2" {
		t.Fatalf("the rotated token should be used: %v", col.hdrs[1])
	}
}

func TestWebhookJSONArrayAndTokenFile(t *testing.T) {
	col := newCollector(t, false)
	f := filepath.Join(t.TempDir(), "tok")
	if err := os.WriteFile(f, []byte("filetoken\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	s := open(t, config.AuditSink{Type: "webhook", URL: col.srv.URL, Format: "json_array", TokenFile: f, Prefix: "Bearer ", FlushInterval: "100ms"})
	s.Send([]byte(line1))
	s.Send([]byte(line2))
	eventually(t, "a delivery", func() bool { return len(strings.Join(col.got(), "")) > 0 })
	body := strings.Join(col.got(), "")
	if body != "["+line1+","+line2+"]" && body != "["+line1+"]" && body != "["+line2+"]" {
		t.Fatalf("a JSON array: %q", body)
	}
	if col.hdrs[0].Get("Content-Type") != "application/json" || col.hdrs[0].Get("Authorization") != "Bearer filetoken" {
		t.Fatalf("headers: %v", col.hdrs[0])
	}
}

func TestWebhookRetriesAServerErrorThenDelivers(t *testing.T) {
	col := newCollector(t, false)
	col.status.Store(503)
	s := open(t, config.AuditSink{Type: "webhook", URL: col.srv.URL, FlushInterval: "100ms"})
	s.Send([]byte(line1))
	eventually(t, "a first attempt", func() bool { return col.calls.Load() >= 1 })
	col.status.Store(200)
	eventually(t, "the retry to succeed", func() bool { return len(col.got()) == 1 })
	if col.got()[0] != line1+"\n" {
		t.Fatalf("the same record is delivered once the collector recovers: %q", col.got())
	}
}

func TestWebhookDropsWhatTheCollectorRejects(t *testing.T) {
	col := newCollector(t, false)
	col.status.Store(401)
	before := metrics.Default.Value("ccgateway_audit_sink_events_total", "sink", "webhook-0", "result", "dropped")
	s := open(t, config.AuditSink{Type: "webhook", URL: col.srv.URL, FlushInterval: "100ms"})
	s.Send([]byte(line1))
	eventually(t, "the drop to be counted", func() bool {
		return metrics.Default.Value("ccgateway_audit_sink_events_total", "sink", "webhook-0", "result", "dropped") > before
	})
	if n := col.calls.Load(); n != 1 {
		t.Fatalf("a rejected request must not be retried (bad token or url): %d attempts", n)
	}
}

func TestAFullQueueNeverBlocksTheCaller(t *testing.T) {
	block := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { <-block }))
	defer srv.Close()
	defer close(block)
	s := open(t, config.AuditSink{Type: "webhook", URL: srv.URL, Queue: 100, BatchSize: 1, FlushInterval: "100ms"})
	start := time.Now()
	for i := 0; i < 2000; i++ {
		s.Send([]byte(line1))
	}
	if time.Since(start) > 2*time.Second {
		t.Fatal("Send must never wait for the collector")
	}
	if metrics.Default.Value("ccgateway_audit_sink_events_total", "sink", "webhook-0", "result", "dropped") == 0 {
		t.Fatal("what does not fit must be counted as dropped")
	}
}

func TestCloseDeliversWhatIsStillQueued(t *testing.T) {
	col := newCollector(t, false)
	m, err := Open([]config.AuditSink{{Type: "webhook", URL: col.srv.URL, FlushInterval: "1m", BatchSize: 1000}}, quiet)
	if err != nil {
		t.Fatal(err)
	}
	m.Send([]byte(line1))
	m.Send([]byte(line2))
	m.Close()
	if body := strings.Join(col.got(), ""); body != line1+"\n"+line2+"\n" {
		t.Fatalf("shutdown must flush the queue (this is how the shutdown record gets out): %q", body)
	}
}

func TestWebhookTrustsOnlyTheConfiguredCA(t *testing.T) {
	col := newCollector(t, true)
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: col.srv.Certificate().Raw})
	ca := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(ca, pemBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	s := open(t, config.AuditSink{Type: "webhook", URL: col.srv.URL, CAFile: ca, FlushInterval: "100ms"})
	s.Send([]byte(line1))
	eventually(t, "delivery over TLS with the given CA", func() bool { return len(col.got()) == 1 })

	// without the CA the certificate is not trusted and nothing is delivered
	col2 := newCollector(t, true)
	s2 := open(t, config.AuditSink{Type: "webhook", URL: col2.srv.URL, FlushInterval: "100ms"})
	s2.Send([]byte(line1))
	time.Sleep(600 * time.Millisecond)
	if len(col2.got()) != 0 {
		t.Fatal("an untrusted collector certificate must not receive the audit log")
	}
}

// ---------- syslog ----------

// readFramed reads RFC 6587 octet-counted messages from a connection.
func readFramed(t *testing.T, c net.Conn, n int) []string {
	t.Helper()
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	r := bufio.NewReader(c)
	var out []string
	for len(out) < n {
		lenStr, err := r.ReadString(' ')
		if err != nil {
			t.Fatalf("read length: %v (have %v)", err, out)
		}
		size, err := strconv.Atoi(strings.TrimSpace(lenStr))
		if err != nil {
			t.Fatalf("bad frame length %q", lenStr)
		}
		buf := make([]byte, size)
		if _, err := io.ReadFull(r, buf); err != nil {
			t.Fatal(err)
		}
		out = append(out, string(buf))
	}
	return out
}

func TestSyslogOverTCPIsRFC5424WithOctetCounting(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	s := open(t, config.AuditSink{Type: "syslog", Network: "tcp", Address: ln.Addr().String(), Facility: "local3", AppName: "gw", FlushInterval: "100ms"})
	s.Send([]byte(line1))
	s.Send([]byte(line2))
	conn, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	got := readFramed(t, conn, 2)
	// local3 = 19: 19*8 + severity. An ok entry is informational (6), a denial a warning (4).
	if !strings.HasPrefix(got[0], "<158>1 2026-12-02T10:00:00.123456Z ") || !strings.Contains(got[0], " gw - ccp - "+line1) {
		t.Fatalf("message 1: %q", got[0])
	}
	if !strings.HasPrefix(got[1], "<156>1 2026-12-02T10:00:01.000000Z ") || !strings.HasSuffix(got[1], " gw - proxy - "+line2) {
		t.Fatalf("message 2: %q", got[1])
	}
}

func TestSyslogOverUDPSendsOneDatagramPerRecord(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	s := open(t, config.AuditSink{Type: "syslog", Network: "udp", Address: pc.LocalAddr().String(), FlushInterval: "100ms"})
	s.Send([]byte(line1))
	_ = pc.SetReadDeadline(time.Now().Add(5 * time.Second))
	buf := make([]byte, 65535)
	n, _, err := pc.ReadFrom(buf)
	if err != nil {
		t.Fatal(err)
	}
	if msg := string(buf[:n]); !strings.HasPrefix(msg, "<134>1 ") || !strings.HasSuffix(msg, " ccgateway - ccp - "+line1) {
		t.Fatalf("datagram: %q", msg)
	}
}

func TestSyslogOverTLSReconnectsAfterTheCollectorRestarts(t *testing.T) {
	cs := httptest.NewTLSServer(http.NotFoundHandler()) // only for a ready-made certificate
	cert := cs.TLS.Certificates[0]
	cs.Close()
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Certificate[0]})
	ca := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(ca, pemBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	// httptest's certificate is valid for 127.0.0.1, example.com
	x, _ := x509.ParseCertificate(cert.Certificate[0])
	_ = x
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}})
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	s := open(t, config.AuditSink{Type: "syslog", Address: addr, CAFile: ca, FlushInterval: "100ms"})
	s.Send([]byte(line1))
	conn, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	if got := readFramed(t, conn, 1); !strings.Contains(got[0], line1) {
		t.Fatalf("first: %q", got)
	}
	conn.Close()
	ln.Close()
	// the collector comes back on the same address; the sink dials again
	ln2, err := tls.Listen("tcp", addr, &tls.Config{Certificates: []tls.Certificate{cert}})
	if err != nil {
		t.Skipf("could not rebind %s: %v", addr, err)
	}
	defer ln2.Close()
	s.Send([]byte(line2))
	s.Send([]byte(line2))
	conn2, err := ln2.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer conn2.Close()
	if got := readFramed(t, conn2, 1); !strings.Contains(got[0], line2) {
		t.Fatalf("after the restart: %q", got)
	}
}
