// Package audit writes a hash-chained JSONL audit log. Each record embeds the
// SHA-256 of the previous record so tampering or truncation is detectable.
// Secret values are never passed to this package.
package audit

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"sync"
	"time"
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
	Subject string            `json:"subject,omitempty"`
	Issuer  string            `json:"issuer,omitempty"`
	Via     []string          `json:"via,omitempty"`
	Claims  map[string]string `json:"claims,omitempty"`
	// ActedBy: who presented a delegation token on Subject's behalf, outermost first.
	ActedBy []string `json:"acted_by,omitempty"`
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
	std  bool // f is stdout: never close or fsync it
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
		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 1<<20), 1<<20)
		for sc.Scan() {
			var e Event
			if json.Unmarshal(sc.Bytes(), &e) == nil && e.Hash != "" {
				l.prev = e.Hash
			}
		}
		f.Close()
	}
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600) //nolint:gosec // operator-configured audit path
	if err != nil {
		return nil, err
	}
	l.f = f
	return l, nil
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
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	prev, n := "genesis", 0
	for sc.Scan() {
		var e Event
		// Lines that are not audit records (JSON log lines, blanks) can share a collected stream.
		// Tampering is still caught: removing or replacing a record breaks the next one's link.
		if err := json.Unmarshal(sc.Bytes(), &e); err != nil || e.Hash == "" {
			continue
		}
		if e.Prev != prev || digest(e) != e.Hash {
			return n, fmt.Errorf("chain broken at record %d", n+1)
		}
		prev = e.Hash
		n++
	}
	return n, sc.Err()
}
