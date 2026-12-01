package e2e

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/cookiejar"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestInitThenRunWorksOutOfTheBox is the "easy to get going" promise: `ccgateway
// init`, start the gateway from its output with no edits, trust the generated
// certificate, and sign in to the console with the generated token.
func TestInitThenRunWorksOutOfTheBox(t *testing.T) {
	bin := buildBinary(t)
	dir := filepath.Join(t.TempDir(), "gw")
	adminPort, ccpPort := freePort(t), freePort(t)

	out, err := exec.Command(bin, "init", "-dir", dir,
		"-admin-port", fmt.Sprint(adminPort), "-ccp-port", fmt.Sprint(ccpPort), "-proxy-port", "0").CombinedOutput()
	if err != nil {
		t.Fatalf("init failed: %v\n%s", err, out)
	}
	if !strings.Contains(string(out), "Next:") || !strings.Contains(string(out), "admin.token") {
		t.Fatalf("init output should tell the user what to do next:\n%s", out)
	}
	if strings.Contains(string(out), mustRead(t, filepath.Join(dir, "admin.token"))) {
		t.Fatal("init must not print the admin token itself")
	}

	var logs strings.Builder
	cmd := exec.Command(bin, "-config", filepath.Join(dir, "config.yaml"))
	cmd.Dir = t.TempDir()
	cmd.Stdout, cmd.Stderr = &logs, &logs
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })

	// Trust only the certificate init generated, and verify the real hostname.
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM([]byte(mustRead(t, filepath.Join(dir, "certs", "server.crt")))) {
		t.Fatal("generated certificate is not valid PEM")
	}
	jar := newJar()
	client := &http.Client{Timeout: 5 * time.Second, Jar: jar,
		Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}}}

	adminURL := fmt.Sprintf("https://localhost:%d", adminPort)
	var lastErr error
	for i := 0; i < 100; i++ {
		resp, err := client.Get(adminURL + "/api/login-options")
		if err == nil {
			resp.Body.Close()
			lastErr = nil
			break
		}
		lastErr = err
		time.Sleep(200 * time.Millisecond)
	}
	if lastErr != nil {
		t.Fatalf("console never came up over HTTPS with the generated certificate: %v\nlogs:\n%s", lastErr, logs.String())
	}

	token := strings.TrimSpace(mustRead(t, filepath.Join(dir, "admin.token")))
	body, _ := json.Marshal(map[string]string{"token": token})
	req, _ := http.NewRequest("POST", adminURL+"/api/login", bytes.NewReader(body))
	req.Header.Set("X-Requested-With", "ccgw")
	resp, err := client.Do(req)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("login with the generated token failed: %v %v", err, resp)
	}
	resp.Body.Close()

	resp, err = client.Get(adminURL + "/api/state")
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("state: %v %v", err, resp)
	}
	var st map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&st)
	resp.Body.Close()
	if st["version"] == nil || st["platform"] == nil {
		t.Fatalf("console state should report version and platform: %v", st)
	}
	if p, _ := st["providers"].([]any); len(p) != 0 {
		t.Fatalf("a fresh install has no safes yet: %v", st["providers"])
	}

	// The CCP endpoint is up with the same certificate.
	resp, err = client.Get(fmt.Sprintf("https://localhost:%d/healthz", ccpPort))
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("CCP /healthz: %v %v", err, resp)
	}
	resp.Body.Close()
}

func mustRead(t *testing.T, p string) string {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func newJar() http.CookieJar {
	j, _ := cookiejar.New(nil)
	return j
}
