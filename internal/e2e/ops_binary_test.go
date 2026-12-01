package e2e

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// proc is a real ccgateway process with its stdout and stderr captured separately.
type proc struct {
	cmd            *exec.Cmd
	dir, cfgPath   string
	stdout, stderr *lockedBuf
	done           chan struct{} // closed when the process has exited; err is then valid
	err            error
}

type lockedBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuf) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}
func (l *lockedBuf) String() string { l.mu.Lock(); defer l.mu.Unlock(); return l.b.String() }

// launch starts the gateway with the given config text. Paths in it are relative to its folder.
func launch(t *testing.T, cfg string) *proc {
	t.Helper()
	bin := buildBinary(t)
	p := &proc{dir: t.TempDir(), stdout: &lockedBuf{}, stderr: &lockedBuf{}, done: make(chan struct{})}
	p.cfgPath = filepath.Join(p.dir, "config.yaml")
	if err := os.Mkdir(filepath.Join(p.dir, "connectors"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p.cfgPath, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	p.cmd = exec.Command(bin, "-config", p.cfgPath)
	p.cmd.Dir = t.TempDir()
	p.cmd.Stdout, p.cmd.Stderr = p.stdout, p.stderr
	if err := p.cmd.Start(); err != nil {
		t.Fatal(err)
	}
	go func() { p.err = p.cmd.Wait(); close(p.done) }()
	t.Cleanup(func() {
		select {
		case <-p.done:
		default:
			_ = p.cmd.Process.Kill()
			<-p.done
		}
	})
	return p
}

func (p *proc) logs() string {
	return "stdout:\n" + p.stdout.String() + "\nstderr:\n" + p.stderr.String()
}

func get(t *testing.T, url string) (int, string) {
	t.Helper()
	c := &http.Client{Timeout: 3 * time.Second}
	resp, err := c.Get(url)
	if err != nil {
		return 0, err.Error()
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

func eventually(t *testing.T, what string, within time.Duration, cond func() bool, p *proc) {
	t.Helper()
	deadline := time.Now().Add(within)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s\n%s", what, p.logs())
}

func baseCfg(ccp, ops int, extra string) string {
	return fmt.Sprintf("audit_file: ./audit.jsonl\nconnectors_dir: ./connectors\nccp:\n  listen: 127.0.0.1:%d\n  insecure_http: true\nops:\n  listen: 127.0.0.1:%d\n%s", ccp, ops, extra)
}

func TestOpsEndpointServesProbesAndMetrics(t *testing.T) {
	ccp, ops := freePort(t), freePort(t)
	p := launch(t, baseCfg(ccp, ops, ""))
	opsURL := fmt.Sprintf("http://127.0.0.1:%d", ops)
	eventually(t, "the gateway to become ready", 20*time.Second, func() bool { c, _ := get(t, opsURL+"/readyz"); return c == 200 }, p)

	if c, body := get(t, opsURL+"/healthz"); c != 200 || body != "ok" {
		t.Fatalf("healthz: %d %q", c, body)
	}
	// a request the gateway denies becomes a metric
	if c, _ := get(t, fmt.Sprintf("http://127.0.0.1:%d/AIMWebService/api/Accounts?AppID=x&Safe=a&Object=b", ccp)); c != 403 {
		t.Fatalf("expected a denied CCP request, got %d", c)
	}
	_, metrics := get(t, opsURL+"/metrics")
	for _, want := range []string{
		"ccgateway_ready 1",
		"ccgateway_build_info{",
		`ccgateway_config_loads_total{result="ok"} 1`,
		`ccgateway_requests_total{caller="",kind="ccp",outcome="denied"} 1`,
		`ccgateway_cache_events_total{event="hit"} 0`,
	} {
		if !strings.Contains(metrics, want) {
			t.Fatalf("metrics are missing %q:\n%s", want, metrics)
		}
	}
	for _, leak := range []string{"password", "secret", "token"} {
		if strings.Contains(strings.ToLower(metrics), leak+"=") || strings.Contains(strings.ToLower(metrics), `"`+leak) {
			t.Fatalf("metrics must never carry credentials (%q):\n%s", leak, metrics)
		}
	}
}

func TestAPortConflictIsAClearStartupError(t *testing.T) {
	taken, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer taken.Close()
	port := taken.Addr().(*net.TCPAddr).Port
	p := launch(t, baseCfg(port, freePort(t), ""))
	select {
	case <-p.done:
		if p.err == nil {
			t.Fatal("the gateway must not exit successfully when it cannot bind its port")
		}
	case <-time.After(15 * time.Second):
		t.Fatalf("the gateway should stop promptly when a port is taken\n%s", p.logs())
	}
	out := p.stderr.String() + p.stdout.String()
	if !strings.Contains(out, "cannot start the CCP endpoint") || !strings.Contains(out, fmt.Sprint(port)) {
		t.Fatalf("the error should name the listener and the address:\n%s", out)
	}
}

func TestJSONLogsOnStderrAndAuditRecordsOnStdout(t *testing.T) {
	ccp, ops := freePort(t), freePort(t)
	cfg := fmt.Sprintf("log_format: json\naudit_file: stdout\nconnectors_dir: ./connectors\nccp:\n  listen: 127.0.0.1:%d\n  insecure_http: true\nops:\n  listen: 127.0.0.1:%d\n", ccp, ops)
	p := launch(t, cfg)
	eventually(t, "the gateway to become ready", 20*time.Second, func() bool {
		c, _ := get(t, fmt.Sprintf("http://127.0.0.1:%d/readyz", ops))
		return c == 200
	}, p)

	var audits int
	sc := bufio.NewScanner(strings.NewReader(p.stdout.String()))
	for sc.Scan() {
		var e map[string]any
		if err := json.Unmarshal(sc.Bytes(), &e); err != nil {
			t.Fatalf("stdout must carry only JSON audit records, got %q", sc.Text())
		}
		if e["kind"] == "startup" && e["hash"] != "" {
			audits++
		}
	}
	if audits != 1 {
		t.Fatalf("expected the startup audit record on stdout:\n%s", p.logs())
	}
	var logs int
	sc = bufio.NewScanner(strings.NewReader(p.stderr.String()))
	for sc.Scan() {
		var e map[string]string
		if err := json.Unmarshal(sc.Bytes(), &e); err != nil {
			t.Fatalf("with log_format json every log line must be JSON, got %q", sc.Text())
		}
		if e["time"] == "" || e["level"] == "" || e["msg"] == "" {
			t.Fatalf("log line lacks time/level/msg: %v", e)
		}
		logs++
	}
	if logs == 0 {
		t.Fatalf("expected JSON log lines on stderr:\n%s", p.logs())
	}
	if _, err := os.Stat(filepath.Join(p.dir, "audit.jsonl")); err == nil {
		t.Fatal("audit_file: stdout must not create a file")
	}
}

func TestWatchConfigReloadsAChangedFileAndReportsABadOneOnce(t *testing.T) {
	ccp, ops := freePort(t), freePort(t)
	p := launch(t, baseCfg(ccp, ops, "watch_config: 1s\n"))
	opsURL := fmt.Sprintf("http://127.0.0.1:%d", ops)
	eventually(t, "the gateway to become ready", 20*time.Second, func() bool { c, _ := get(t, opsURL+"/readyz"); return c == 200 }, p)

	audit := func() string { b, _ := os.ReadFile(filepath.Join(p.dir, "audit.jsonl")); return string(b) }

	// a valid change on disk (what a ConfigMap update looks like) is applied without a signal
	if err := os.WriteFile(p.cfgPath, []byte(baseCfg(ccp, ops, "watch_config: 1s\ncallers: [{name: later, cidrs: [10.0.0.0/8]}]\n")), 0o600); err != nil {
		t.Fatal(err)
	}
	eventually(t, "the changed file to be reloaded", 15*time.Second, func() bool {
		return strings.Contains(audit(), `"kind":"reload","outcome":"ok"`)
	}, p)

	// an invalid change is rejected, reported once, and the gateway keeps serving
	if err := os.WriteFile(p.cfgPath, []byte(baseCfg(ccp, ops, "watch_config: 1s\nfleet_size: -3\n")), 0o600); err != nil {
		t.Fatal(err)
	}
	eventually(t, "the bad file to be reported", 15*time.Second, func() bool {
		return strings.Contains(audit(), `"kind":"reload","outcome":"error"`)
	}, p)
	time.Sleep(2500 * time.Millisecond) // two more checks: it must not report the same bad file again
	if n := strings.Count(audit(), `"kind":"reload","outcome":"error"`); n != 1 {
		t.Fatalf("a rejected config must be reported once, got %d reports", n)
	}
	if c, _ := get(t, opsURL+"/readyz"); c != 200 {
		t.Fatal("the gateway must keep serving after rejecting a bad config")
	}
	_, metrics := get(t, opsURL+"/metrics")
	if !strings.Contains(metrics, `ccgateway_config_loads_total{result="error"} 1`) {
		t.Fatalf("the rejected load should be counted:\n%s", metrics)
	}
}
