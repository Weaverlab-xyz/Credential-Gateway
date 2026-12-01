package main

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestJSONLogLinesCarryTimeLevelAndMessage(t *testing.T) {
	var buf bytes.Buffer
	fixed := time.Date(2026, 12, 1, 10, 0, 0, 123000000, time.UTC)
	j := &jsonLog{out: &buf, now: func() time.Time { return fixed }}
	for _, line := range []string{
		"admin console listening on https://:9443\n",
		"WARNING: /etc/ccgateway/admin.token is accessible to other users\n",
		"ERROR: gateway stopped: boom\n",
		"AUDIT WRITE FAILED: disk full\n",
	} {
		if n, err := j.Write([]byte(line)); err != nil || n != len(line) {
			t.Fatalf("write: n=%d err=%v", n, err)
		}
	}
	lines := strings.Split(strings.TrimRight(buf.String(), "\n"), "\n")
	if len(lines) != 4 {
		t.Fatalf("one line per log call, got %d:\n%s", len(lines), buf.String())
	}
	want := []string{"info", "warn", "error", "error"}
	for i, l := range lines {
		var m map[string]string
		if err := json.Unmarshal([]byte(l), &m); err != nil {
			t.Fatalf("line %d is not JSON: %q", i, l)
		}
		if m["level"] != want[i] || m["time"] != "2026-12-01T10:00:00.123Z" || m["msg"] == "" || strings.HasSuffix(m["msg"], "\n") {
			t.Fatalf("line %d: %v", i, m)
		}
	}
}

func TestJSONLogEscapesAwkwardMessages(t *testing.T) {
	var buf bytes.Buffer
	j := &jsonLog{out: &buf, now: time.Now}
	_, _ = j.Write([]byte("a \"quoted\" value with \\ and a tab\there\n"))
	var m map[string]string
	if err := json.Unmarshal(bytes.TrimSpace(buf.Bytes()), &m); err != nil || !strings.Contains(m["msg"], `"quoted"`) {
		t.Fatalf("not valid JSON or lost content: %v %q", err, buf.String())
	}
}
