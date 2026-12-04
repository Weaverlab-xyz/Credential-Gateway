package audit_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Weaverlab-xyz/Credential-Gateway/internal/audit"
)

// A request can carry megabytes of attacker-chosen text. It must not make the log unreadable.
func TestHugeFieldsAreClippedAndLogStaysVerifiable(t *testing.T) {
	p := filepath.Join(t.TempDir(), "a.jsonl")
	l, err := audit.Open(p)
	if err != nil {
		t.Fatal(err)
	}
	huge := strings.Repeat("<", 600_000) // JSON-escapes to six bytes each
	l.Log(audit.Event{Kind: "ccp", Outcome: "denied", Ref: map[string]string{"app_id": huge}, Detail: huge,
		Asserted: map[string]string{"reason": huge}, Actor: &audit.Actor{Subject: huge}})
	l.Log(audit.Event{Kind: "ccp", Outcome: "ok"})
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(p)
	if len(raw) > 64<<10 {
		t.Fatalf("two records took %d bytes", len(raw))
	}
	if n, err := audit.Verify(p); err != nil || n != 2 {
		t.Fatalf("n=%d err=%v", n, err)
	}
	// the chain also resumes after a restart
	l2, _ := audit.Open(p)
	l2.Log(audit.Event{Kind: "ccp", Outcome: "ok"})
	l2.Close()
	if n, err := audit.Verify(p); err != nil || n != 3 {
		t.Fatalf("after restart n=%d err=%v", n, err)
	}
}

// A log written before clipping existed may hold a huge line; readers must get past it.
func TestVerifyAndTailReadPastAnOversizedLine(t *testing.T) {
	p := filepath.Join(t.TempDir(), "a.jsonl")
	write(t, p, 2)
	f, _ := os.OpenFile(p, os.O_APPEND|os.O_WRONLY, 0o600)
	f.WriteString(strings.Repeat("z", 3<<20) + "\n") // not a record: ignored, not fatal
	f.Close()
	write(t, p, 2)
	if _, err := audit.Verify(p); err != nil {
		t.Fatalf("verify: %v", err)
	}
	got, err := audit.Tail(p, 100)
	if err != nil || len(got) != 4 {
		t.Fatalf("tail: %d %v", len(got), err)
	}
}

func TestTailReturnsTheLastRecordsOldestFirst(t *testing.T) {
	p := filepath.Join(t.TempDir(), "a.jsonl")
	write(t, p, 50)
	got, err := audit.Tail(p, 5)
	if err != nil || len(got) != 5 {
		t.Fatalf("%d %v", len(got), err)
	}
	if len(got[0].Detail) != 45 || len(got[4].Detail) != 49 {
		t.Fatalf("wrong records: %d..%d", len(got[0].Detail), len(got[4].Detail))
	}
	if _, err := audit.Tail(filepath.Join(t.TempDir(), "none"), 5); err == nil {
		t.Fatal("a missing file should be an error")
	}
}
