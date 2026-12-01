package main

import (
	"encoding/json"
	"io"
	"log"
	"os"
	"strings"
	"sync"
	"time"
)

// jsonLog writes each standard-logger line as one JSON object, which log collectors
// (Loki, Elastic, CloudWatch, Datadog, ...) can index without parsing free text:
//
//	{"time":"2026-12-01T10:00:00.123Z","level":"warn","msg":"WARNING: ..."}
//
// The level is read from the message prefix the gateway already uses.
type jsonLog struct {
	mu  sync.Mutex
	out io.Writer
	now func() time.Time
}

func (j *jsonLog) Write(p []byte) (int, error) {
	msg := strings.TrimRight(string(p), "\r\n")
	level := "info"
	switch {
	case strings.HasPrefix(msg, "ERROR"), strings.HasPrefix(msg, "AUDIT"):
		level = "error"
	case strings.HasPrefix(msg, "WARNING"):
		level = "warn"
	}
	b, err := json.Marshal(map[string]string{"time": j.now().UTC().Format(time.RFC3339Nano), "level": level, "msg": msg})
	if err != nil {
		return 0, err
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	if _, err := j.out.Write(append(b, '\n')); err != nil {
		return 0, err
	}
	return len(p), nil
}

// setupLogging switches the standard logger to JSON when configured. Logs go to stderr so they
// never mix with audit records, which can go to stdout.
func setupLogging(format string) {
	if format != "json" {
		return
	}
	log.SetFlags(0)
	log.SetOutput(&jsonLog{out: os.Stderr, now: time.Now})
}
