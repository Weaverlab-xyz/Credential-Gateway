// Package audit writes a hash-chained JSONL audit log. Each record embeds the
// SHA-256 of the previous record so tampering or truncation is detectable.
// Secret values are never passed to this package.
package audit

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

type Event struct {
	Time      string            `json:"ts"`
	Kind      string            `json:"kind"` // ccp, proxy, startup
	Outcome   string            `json:"outcome"`
	Caller    string            `json:"caller,omitempty"`
	Provider  string            `json:"provider,omitempty"`
	Ref       map[string]string `json:"ref,omitempty"`
	Connector string            `json:"connector,omitempty"`
	Detail    string            `json:"detail,omitempty"`
	// RequestID is the X-Request-Id of the request (the caller's, or one the gateway made) and
	// TraceID the W3C trace id, so an entry can be matched to the application's and the
	// destination's own logs.
	RequestID string `json:"request_id,omitempty"`
	TraceID   string `json:"trace_id,omitempty"`
	// Actor is who the gateway verified the request to be (a token's subject and chosen claims, a
	// certificate's identity); Asserted is what the client claimed about itself and the gateway did
	// not check (configured headers, a CCP Reason). Never trust Asserted for authorization.
	Actor    *Actor            `json:"actor,omitempty"`
	Asserted map[string]string `json:"asserted,omitempty"`
	Prev     string            `json:"prev"`
	Hash     string            `json:"hash"`
}

// Actor is the workload behind a request, as far as the gateway could verify.
type Actor struct {
	Subject  string            `json:"subject,omitempty"`
	SpiffeID string            `json:"spiffe_id,omitempty"` // the device or workload, when Subject is a person's token subject
	Issuer   string            `json:"issuer,omitempty"`
	Via      []string          `json:"via,omitempty"`
	Claims   map[string]string `json:"claims,omitempty"`
}

type Logger struct {
	// OnEvent, if set, is called for every event after it is recorded (used for metrics).
	// It must not block and must not log.
	OnEvent func(Event)

	// sink, if set, receives every record's exact JSON line (the one written to the file, hash
	// and all) after it is recorded. It must not block: a slow collector must never slow a request.
	sink func(line []byte)

	mu   sync.Mutex
	f    *os.File
	path string // the file f was opened from ("" for stdout or a discarding logger)
	std  bool   // f is stdout: never close or fsync it
	prev string
}

// Open appends to path, resuming the chain from the last record. An empty path
// returns a logger that discards (still usable). The path "stdout" (or "-") writes the
// records, one JSON object per line, to standard output for a log collector: the right
// choice in a container, whose disk is ephemeral. Each process keeps its own chain.
func Open(path string) (*Logger, error) {
	l := &Logger{prev: "genesis"}
	if path == "" {
		return l, nil
	}
	if path == "-" || path == "stdout" {
		l.f, l.std = os.Stdout, true
		return l, nil
	}
	if f, err := os.Open(path); err == nil { //nolint:gosec // operator-configured audit path
		_ = eachLine(f, func(line []byte) {
			var e Event
			if json.Unmarshal(line, &e) == nil && e.Hash != "" {
				l.prev = e.Hash
			}
		})
		f.Close()
	}
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600) //nolint:gosec // operator-configured audit path
	if err != nil {
		return nil, err
	}
	l.f, l.path = f, path
	return l, nil
}

// Reopen starts a new file at the same path and continues the chain into it. It is for log rotation: a
// rotation tool renames audit.jsonl, then signals the gateway (SIGHUP), which calls this so that new records
// go to a fresh file instead of the renamed one. The new file begins with a "rotate" record whose prev is the
// last hash of the old file, which is how Verify (and a person) can see the two files belong together.
// It does nothing for a logger that writes to standard output or discards.
func (l *Logger) Reopen() error {
	l.mu.Lock()
	if l.path == "" || l.std || l.f == nil {
		l.mu.Unlock()
		return nil
	}
	f, err := os.OpenFile(l.path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600) //nolint:gosec // operator-configured audit path
	if err != nil {
		l.mu.Unlock()
		return err // keep writing to the old file: losing records is worse than a stale name
	}
	old := l.f
	l.f = f
	l.mu.Unlock()
	_ = old.Close()
	l.Log(Event{Kind: "rotate", Outcome: "ok", Detail: "audit log reopened; this file continues the chain of the previous one"})
	return nil
}

func (l *Logger) Close() error {
	if l.f != nil && !l.std {
		return l.f.Close()
	}
	return nil
}

func digest(e Event) string {
	e.Hash = ""
	b, _ := json.Marshal(e)
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// SetSink makes fn receive the JSON line of every record from now on. fn must not block.
func (l *Logger) SetSink(fn func(line []byte)) {
	l.mu.Lock()
	l.sink = fn
	l.mu.Unlock()
}

// Log appends an event.
func (l *Logger) Log(e Event) {
	e = clipEvent(e) // before hashing: what is hashed is what is written
	l.mu.Lock()
	defer l.mu.Unlock()
	e.Time = time.Now().UTC().Format(time.RFC3339Nano)
	e.Prev = l.prev
	e.Hash = digest(e)
	l.prev = e.Hash
	if l.OnEvent != nil {
		defer l.OnEvent(e)
	}
	b, _ := json.Marshal(e)
	if l.sink != nil {
		defer l.sink(b)
	}
	if l.f == nil {
		return
	}
	// A failed audit write must never be silent: surface it on stderr so
	// operators can alert on it (the chain will then show the gap).
	if _, err := l.f.Write(append(b, '\n')); err != nil {
		log.Printf("AUDIT WRITE FAILED: %v", err)
		return
	}
	if l.std { // stdout is a pipe or terminal: there is nothing to fsync
		return
	}
	if err := l.f.Sync(); err != nil {
		log.Printf("AUDIT SYNC FAILED: %v", err)
	}
}

// Verify checks the chain of a log file.
func Verify(path string) (int, error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	prev, n := "genesis", 0
	var broken error
	err = eachLine(f, func(line []byte) {
		if broken != nil {
			return
		}
		var e Event
		// Lines that are not audit records (JSON log lines, blanks) can share a collected stream.
		// Tampering is still caught: removing or replacing a record breaks the next one's link.
		if err := json.Unmarshal(line, &e); err != nil || e.Hash == "" {
			return
		}
		// A rotated file begins with a "rotate" record that continues the previous file's chain. That is
		// accepted only as the very first record, so cutting records off the front still breaks the chain.
		if n == 0 && e.Kind == "rotate" && e.Prev != "genesis" {
			prev = e.Prev
		}
		if e.Prev != prev || digest(e) != e.Hash {
			broken = fmt.Errorf("chain broken at record %d", n+1)
			return
		}
		prev = e.Hash
		n++
	})
	if broken != nil {
		return n, broken
	}
	return n, err
}

// eachLine calls fn with every line of r. It has no line-length limit, so a record that was
// written large (by an older version, or by hand) cannot stop a reader from seeing the records
// after it.
func eachLine(r io.Reader, fn func(line []byte)) error {
	br := bufio.NewReaderSize(r, 64<<10)
	for {
		line, err := br.ReadBytes('\n')
		if len(line) > 0 {
			fn(line)
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			return err
		}
	}
}

// Tail returns up to n of the last records of the log at path, oldest first, reading backwards
// from the end so a large log costs no more than the records asked for (and at most maxTailBytes).
func Tail(path string, n int) ([]Event, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	size := st.Size()
	var buf []byte
	pos := size
	for pos > 0 && int64(len(buf)) < maxTailBytes {
		step := int64(256 << 10)
		if step > pos {
			step = pos
		}
		pos -= step
		chunk := make([]byte, step)
		if _, err := f.ReadAt(chunk, pos); err != nil && !errors.Is(err, io.EOF) {
			return nil, err
		}
		buf = append(chunk, buf...)
		if strings.Count(string(buf), "\n") > n+1 {
			break
		}
	}
	lines := strings.Split(string(buf), "\n")
	if pos > 0 && len(lines) > 0 {
		lines = lines[1:] // the first line is a fragment of a longer one
	}
	var out []Event
	for _, l := range lines {
		var e Event
		if json.Unmarshal([]byte(l), &e) == nil && e.Hash != "" {
			out = append(out, e)
		}
	}
	if len(out) > n {
		out = out[len(out)-n:]
	}
	return out, nil
}

const maxTailBytes = 16 << 20

// Limits on what one record may carry. Request text (an AppID, a host, a path, a Reason) is chosen by
// whoever sends the request, so it is clipped: one huge value must not make the log unreadable.
const (
	maxField   = 1024
	maxMapKeys = 32
)

func clip(s string) string {
	if len(s) <= maxField {
		return s
	}
	cut := maxField
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + "...(clipped)"
}

func clipMap(m map[string]string) map[string]string {
	if m == nil {
		return nil
	}
	out := make(map[string]string, len(m))
	for k, v := range m {
		if len(out) >= maxMapKeys {
			out["..."] = "(more entries clipped)"
			break
		}
		out[clip(k)] = clip(v)
	}
	return out
}

func clipEvent(e Event) Event {
	e.Kind, e.Outcome, e.Caller, e.Provider = clip(e.Kind), clip(e.Outcome), clip(e.Caller), clip(e.Provider)
	e.Connector, e.Detail, e.RequestID, e.TraceID = clip(e.Connector), clip(e.Detail), clip(e.RequestID), clip(e.TraceID)
	e.Ref, e.Asserted = clipMap(e.Ref), clipMap(e.Asserted)
	if e.Actor != nil {
		a := *e.Actor
		a.Subject, a.SpiffeID, a.Issuer, a.Claims = clip(a.Subject), clip(a.SpiffeID), clip(a.Issuer), clipMap(a.Claims)
		if len(a.Via) > maxMapKeys {
			a.Via = a.Via[:maxMapKeys]
		}
		e.Actor = &a
	}
	return e
}
