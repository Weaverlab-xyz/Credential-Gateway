package audit_test

import (
	"bufio"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Weaverlab-xyz/Credential-Gateway/internal/audit"
)

func write(t *testing.T, path string, n int) {
	t.Helper()
	l, err := audit.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < n; i++ {
		l.Log(audit.Event{Kind: "proxy", Outcome: "ok", Detail: strings.Repeat("x", i)})
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestChainVerifiesAndResumesAcrossRestarts(t *testing.T) {
	p := filepath.Join(t.TempDir(), "a.jsonl")
	write(t, p, 3)
	write(t, p, 2) // a restart continues the same chain
	if n, err := audit.Verify(p); err != nil || n != 5 {
		t.Fatalf("n=%d err=%v", n, err)
	}
}

func TestTamperingAndRemovalAreDetected(t *testing.T) {
	p := filepath.Join(t.TempDir(), "a.jsonl")
	write(t, p, 5)
	raw, _ := os.ReadFile(p)
	lines := strings.Split(strings.TrimRight(string(raw), "\n"), "\n")

	edited := append([]string{}, lines...)
	edited[2] = strings.Replace(edited[2], `"outcome":"ok"`, `"outcome":"no"`, 1)
	if err := os.WriteFile(p, []byte(strings.Join(edited, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := audit.Verify(p); err == nil {
		t.Fatal("an edited record must break the chain")
	}

	removed := append(append([]string{}, lines[:2]...), lines[3:]...)
	if err := os.WriteFile(p, []byte(strings.Join(removed, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := audit.Verify(p); err == nil {
		t.Fatal("a removed record must break the chain")
	}
}

func TestVerifyIgnoresLogLinesInACollectedStreamButStillCatchesRemoval(t *testing.T) {
	p := filepath.Join(t.TempDir(), "a.jsonl")
	write(t, p, 4)
	raw, _ := os.ReadFile(p)
	lines := strings.Split(strings.TrimRight(string(raw), "\n"), "\n")
	noisy := []string{`{"time":"t","level":"info","msg":"listening"}`, lines[0], "plain text log line", lines[1], "", lines[2], `{"level":"warn"}`, lines[3]}
	if err := os.WriteFile(p, []byte(strings.Join(noisy, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if n, err := audit.Verify(p); err != nil || n != 4 {
		t.Fatalf("log lines mixed into the stream must be skipped: n=%d err=%v", n, err)
	}
	// Dropping a real record from the same noisy stream is still detected.
	dropped := []string{noisy[0], lines[0], noisy[2], noisy[5], noisy[7]}
	if err := os.WriteFile(p, []byte(strings.Join(dropped, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := audit.Verify(p); err == nil {
		t.Fatal("removing a record must still be caught when log lines are interleaved")
	}
}

func TestStdoutModeWritesChainedJSONLinesAndLeavesStdoutOpen(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	orig := os.Stdout
	os.Stdout = w
	defer func() { os.Stdout = orig }()

	l, err := audit.Open("stdout")
	if err != nil {
		t.Fatal(err)
	}
	l.Log(audit.Event{Kind: "ccp", Outcome: "ok"})
	l.Log(audit.Event{Kind: "ccp", Outcome: "denied"})
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := w.WriteString("still open\n"); err != nil {
		t.Fatalf("closing the audit logger must not close stdout: %v", err)
	}
	_ = w.Close()

	var evs []audit.Event
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		var e audit.Event
		if json.Unmarshal(sc.Bytes(), &e) == nil && e.Hash != "" {
			evs = append(evs, e)
		}
	}
	if len(evs) != 2 || evs[0].Prev != "genesis" || evs[1].Prev != evs[0].Hash {
		t.Fatalf("stdout records should form a chain: %+v", evs)
	}
}

func TestOnEventHookSeesEveryRecordedEvent(t *testing.T) {
	l, _ := audit.Open("")
	var seen []audit.Event
	l.OnEvent = func(e audit.Event) { seen = append(seen, e) }
	l.Log(audit.Event{Kind: "proxy", Outcome: "throttled", Connector: "github"})
	if len(seen) != 1 || seen[0].Outcome != "throttled" || seen[0].Connector != "github" || seen[0].Hash == "" {
		t.Fatalf("hook got %+v", seen)
	}
}

func TestSinkReceivesTheExactLineThatIsWrittenToTheFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	l, err := audit.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	l.SetSink(func(line []byte) { got = append(got, string(line)) })
	l.Log(audit.Event{Kind: "ccp", Outcome: "ok", Caller: "a"})
	l.Log(audit.Event{Kind: "proxy", Outcome: "denied"})
	_ = l.Close()

	f, _ := os.Open(path)
	defer f.Close()
	var file []string
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		file = append(file, sc.Text())
	}
	if len(got) != 2 || len(file) != 2 || got[0] != file[0] || got[1] != file[1] {
		t.Fatalf("the sink must get the same lines as the file (hash chain included):\nsink: %q\nfile: %q", got, file)
	}
	if n, err := audit.Verify(path); err != nil || n != 2 {
		t.Fatalf("the chain is still valid: %d %v", n, err)
	}
}

func TestSinkWorksWithoutAnAuditFile(t *testing.T) {
	l, _ := audit.Open("")
	var n int
	l.SetSink(func([]byte) { n++ })
	l.Log(audit.Event{Kind: "ccp", Outcome: "ok"})
	if n != 1 {
		t.Fatalf("a gateway with no audit file can still forward to a collector: %d", n)
	}
}
