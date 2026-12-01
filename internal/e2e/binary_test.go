package e2e

import (
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

// gateway is a real ccgateway process started from a built binary.
type gateway struct {
	cmd     *exec.Cmd
	dir     string // config directory
	cfgPath string
	port    int
	out     *strings.Builder
}

func freePort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

var (
	buildOnce sync.Once
	builtPath string
	builtErr  error
	builtDir  string
)

// buildBinary returns a ccgateway binary: $CCGATEWAY_BIN if set (lets a test binary
// cross-compiled for another OS run where the Go toolchain is absent), otherwise one
// build shared by every test in the package (removed by TestMain).
func buildBinary(t *testing.T) string {
	t.Helper()
	if p := os.Getenv("CCGATEWAY_BIN"); p != "" {
		return p
	}
	if testing.Short() {
		t.Skip("builds and runs the real binary")
	}
	buildOnce.Do(func() {
		builtDir, builtErr = os.MkdirTemp("", "ccgateway-e2e-")
		if builtErr != nil {
			return
		}
		builtPath = filepath.Join(builtDir, "ccgateway")
		if runtime.GOOS == "windows" {
			builtPath += ".exe"
		}
		if out, err := exec.Command("go", "build", "-o", builtPath, "github.com/Weaverlab-xyz/Credential-Gateway/cmd/ccgateway").CombinedOutput(); err != nil {
			builtErr = fmt.Errorf("build: %w: %s", err, out)
		}
	})
	if builtErr != nil {
		t.Fatal(builtErr)
	}
	return builtPath
}

// startGateway runs the binary with a config that uses RELATIVE paths, from a
// working directory unrelated to the config (as a service would be), so it
// proves paths resolve against the config file's directory.
func startGateway(t *testing.T) *gateway {
	t.Helper()
	bin := buildBinary(t)
	g := &gateway{dir: t.TempDir(), port: freePort(t), out: &strings.Builder{}}
	g.cfgPath = filepath.Join(g.dir, "config.yaml")
	if err := os.Mkdir(filepath.Join(g.dir, "connectors"), 0o700); err != nil {
		t.Fatal(err)
	}
	cfg := fmt.Sprintf("audit_file: ./audit.jsonl\nconnectors_dir: ./connectors\nccp:\n  listen: 127.0.0.1:%d\n  insecure_http: true\n", g.port)
	if err := os.WriteFile(g.cfgPath, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	g.cmd = exec.Command(bin, "-config", g.cfgPath)
	g.cmd.Dir = t.TempDir() // NOT the config directory
	g.cmd.Stdout, g.cmd.Stderr = g.out, g.out
	if err := g.cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if g.cmd.ProcessState == nil {
			_ = g.cmd.Process.Kill()
			_ = g.cmd.Wait()
		}
	})
	g.waitHealthy(t)
	return g
}

func (g *gateway) waitHealthy(t *testing.T) {
	t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		resp, err := http.Get(fmt.Sprintf("http://127.0.0.1:%d/healthz", g.port))
		if err == nil {
			resp.Body.Close()
			if resp.StatusCode == 200 {
				return
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("gateway never became healthy; output:\n%s", g.out.String())
}

func (g *gateway) auditText(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(g.dir, "audit.jsonl"))
	if err != nil {
		t.Fatalf("audit log must be created next to the config, not in the working directory: %v", err)
	}
	return string(b)
}

func TestBinaryRunsFromAnyWorkingDirectory(t *testing.T) {
	g := startGateway(t)
	if a := g.auditText(t); !strings.Contains(a, `"kind":"startup"`) {
		t.Fatalf("no startup event in audit log:\n%s", a)
	}
	// The relative audit path must NOT have been created in the process's working directory.
	if _, err := os.Stat(filepath.Join(g.cmd.Dir, "audit.jsonl")); err == nil {
		t.Fatal("audit.jsonl was created in the working directory instead of next to the config")
	}
}

func TestBinaryReportsVersion(t *testing.T) {
	bin := buildBinary(t)
	out, err := exec.Command(bin, "version").CombinedOutput()
	if err != nil || !strings.Contains(string(out), runtime.GOOS+"/"+runtime.GOARCH) {
		t.Fatalf("version output: %q err=%v", out, err)
	}
}
