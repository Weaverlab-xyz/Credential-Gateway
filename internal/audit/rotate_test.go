package audit_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Weaverlab-xyz/Credential-Gateway/internal/audit"
)

// Rotation: a tool renames the file and signals the gateway, which must start a fresh file that continues
// the chain, so that both files verify and nothing is lost between them.
func TestReopenContinuesTheChainIntoANewFile(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "audit.jsonl")
	l, err := audit.Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	for i := 0; i < 3; i++ {
		l.Log(audit.Event{Kind: "proxy", Outcome: "ok"})
	}
	old := filepath.Join(dir, "audit.jsonl.1")
	if err := os.Rename(p, old); err != nil {
		t.Skipf("cannot rename an open file here: %v", err) // Windows
	}
	if err := l.Reopen(); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		l.Log(audit.Event{Kind: "proxy", Outcome: "ok"})
	}

	if n, err := audit.Verify(old); err != nil || n != 3 {
		t.Fatalf("the rotated file: n=%d err=%v", n, err)
	}
	if n, err := audit.Verify(p); err != nil || n != 3 { // the rotate record and two more
		t.Fatalf("the new file must verify by itself: n=%d err=%v", n, err)
	}
	// the new file's first record names the last hash of the old one
	oldEvents, _ := audit.Tail(old, 1)
	newEvents, _ := audit.Tail(p, 10)
	if newEvents[0].Kind != "rotate" || newEvents[0].Prev != oldEvents[0].Hash {
		t.Fatalf("the new file should start with a rotate record continuing the old chain: %+v", newEvents[0])
	}
}

// The continuation is accepted only as the first record: cutting records off the front still breaks the chain.
func TestRotateContinuationDoesNotHideRemovedRecords(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "audit.jsonl")
	l, _ := audit.Open(p)
	defer l.Close()
	l.Log(audit.Event{Kind: "proxy", Outcome: "ok"})
	if err := os.Rename(p, filepath.Join(dir, "old")); err != nil {
		t.Skipf("cannot rename an open file here: %v", err)
	}
	if err := l.Reopen(); err != nil {
		t.Fatal(err)
	}
	l.Log(audit.Event{Kind: "proxy", Outcome: "ok"})
	l.Log(audit.Event{Kind: "proxy", Outcome: "ok"})

	raw, _ := os.ReadFile(p)
	lines := strings.Split(strings.TrimRight(string(raw), "\n"), "\n")
	// drop the rotate record: what remains starts with an ordinary record whose prev is not "genesis"
	if err := os.WriteFile(p, []byte(strings.Join(lines[1:], "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := audit.Verify(p); err == nil {
		t.Fatal("a file that starts in the middle of a chain must not verify")
	}
	// a record dropped from the middle still breaks it
	if err := os.WriteFile(p, []byte(lines[0]+"\n"+lines[2]+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := audit.Verify(p); err == nil {
		t.Fatal("a removed record must break the chain")
	}
}

func TestReopenIsANoOpWithoutAFile(t *testing.T) {
	l, _ := audit.Open("")
	if err := l.Reopen(); err != nil {
		t.Fatal(err)
	}
	l, _ = audit.Open("stdout")
	if err := l.Reopen(); err != nil {
		t.Fatal(err)
	}
}
