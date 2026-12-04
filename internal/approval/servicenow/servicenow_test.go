package servicenow

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Weaverlab-xyz/Credential-Gateway/internal/approval"
	"github.com/Weaverlab-xyz/Credential-Gateway/internal/config"
)

// fakeNow is a ServiceNow table API that keeps records in memory, newest last.
type fakeNow struct {
	mu       sync.Mutex
	recs     []map[string]any
	posts    int
	gets     int
	fail     int // when set, every call answers this status
	clock    time.Time
	lastPOST map[string]any
	auth     string
}

func (f *fakeNow) handler(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.auth = r.Header.Get("Authorization")
	if f.fail != 0 {
		w.WriteHeader(f.fail)
		return
	}
	switch r.Method {
	case http.MethodGet:
		f.gets++
		q := r.URL.Query().Get("sysparm_query")
		key := strings.TrimPrefix(strings.SplitN(q, "^", 2)[0], "correlation_id=")
		var out []map[string]any
		for i := len(f.recs) - 1; i >= 0; i-- {
			if f.recs[i]["correlation_id"] == key {
				out = append(out, f.recs[i])
				break
			}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"result": out})
	case http.MethodPost:
		f.posts++
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		f.lastPOST = body
		body["number"] = fmt.Sprintf("CHG%07d", len(f.recs)+1)
		body["sys_updated_on"] = f.clock.Format(timeFormat)
		f.recs = append(f.recs, body)
		_ = json.NewEncoder(w).Encode(map[string]any{"result": body})
	}
}

// decide changes the newest record's decision, as an approver in ServiceNow would.
func (f *fakeNow) decide(state string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	r := f.recs[len(f.recs)-1]
	r["approval"] = state
	r["sys_updated_on"] = f.clock.Format(timeFormat)
}

type rig struct {
	f   *fakeNow
	srv *httptest.Server
	now time.Time
}

func newRig(t *testing.T) *rig {
	t.Helper()
	r := &rig{now: time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)}
	r.f = &fakeNow{clock: r.now}
	r.srv = httptest.NewServer(http.HandlerFunc(r.f.handler))
	t.Cleanup(r.srv.Close)
	return r
}

func (r *rig) advance(d time.Duration) {
	r.now = r.now.Add(d)
	r.f.mu.Lock()
	r.f.clock = r.now
	r.f.mu.Unlock()
}

func (r *rig) client(t *testing.T) *Client {
	t.Helper()
	t.Setenv("SN_TOKEN", "tok")
	c, err := New(config.Approver{Name: "snow", Type: "servicenow", URL: r.srv.URL, Table: "change_request", TokenEnv: "SN_TOKEN"})
	if err != nil {
		t.Fatal(err)
	}
	c.Now = func() time.Time { return r.now }
	return c
}

func info() approval.Info {
	return approval.Info{Caller: "billing", Subject: "run-7", Target: "ccp:Prod/db", Reason: "nightly export",
		Policy: approval.Policy{GrantTTL: 15 * time.Minute}}
}

func decide(c *Client, i approval.Info) approval.Decision { return c.Decide(context.Background(), i) }

func TestARequestOpensOneRecordAndWaits(t *testing.T) {
	r := newRig(t)
	c := r.client(t)
	d := decide(c, info())
	if d.Allowed || d.PendingID != "CHG0000001" {
		t.Fatalf("first request should wait on a new record: %+v", d)
	}
	r.advance(time.Minute)
	if d := decide(c, info()); d.Allowed || d.PendingID != "CHG0000001" {
		t.Fatalf("a retry must reuse the record: %+v", d)
	}
	if r.f.posts != 1 {
		t.Fatalf("one record expected, %d created", r.f.posts)
	}
	if r.f.lastPOST["correlation_id"] != Key(info()) || r.f.lastPOST["approval"] != "requested" {
		t.Fatalf("record not tagged for correlation: %v", r.f.lastPOST)
	}
	if r.f.auth != "Bearer tok" {
		t.Fatalf("token not sent from the environment variable: %q", r.f.auth)
	}
}

func TestApprovalLetsTheRequestThroughUntilTheGrantRunsOut(t *testing.T) {
	r := newRig(t)
	c := r.client(t)
	decide(c, info())
	r.advance(time.Minute)
	r.f.decide("approved")
	r.advance(pollEvery + time.Second) // past the cached "waiting" answer
	d := decide(c, info())
	if !d.Allowed || d.GrantID != "CHG0000001" || d.Approver != "servicenow:CHG0000001" {
		t.Fatalf("approved record should allow: %+v", d)
	}
	r.advance(16 * time.Minute) // grant (15m) over
	d = decide(c, info())
	if d.Allowed || d.PendingID != "CHG0000002" {
		t.Fatalf("an old approval must not carry on: a new record is needed: %+v", d)
	}
}

func TestRejectionStandsThenAllowsANewRequest(t *testing.T) {
	r := newRig(t)
	c := r.client(t)
	decide(c, info())
	r.f.decide("rejected")
	r.advance(pollEvery + time.Second)
	d := decide(c, info())
	if !d.Denied || d.PendingID != "CHG0000001" || d.Allowed {
		t.Fatalf("rejected record should deny: %+v", d)
	}
	r.advance(16 * time.Minute) // cool-off (15m) over
	d = decide(c, info())
	if d.Denied || d.Allowed || d.PendingID != "CHG0000002" {
		t.Fatalf("after the cool-off a new request may be made: %+v", d)
	}
}

func TestACancelledRecordIsAskedAgain(t *testing.T) {
	r := newRig(t)
	c := r.client(t)
	decide(c, info())
	r.f.decide("cancelled")
	r.advance(pollEvery + time.Second)
	if d := decide(c, info()); d.PendingID != "CHG0000002" {
		t.Fatalf("a withdrawn request should be replaced: %+v", d)
	}
}

// ServiceNow being unreachable or wrong must never let a request through.
func TestFailsClosed(t *testing.T) {
	for _, status := range []int{401, 403, 500, 503} {
		r := newRig(t)
		r.f.fail = status
		d := decide(r.client(t), info())
		if d.Allowed || !d.Unavailable || d.Detail == "" {
			t.Fatalf("HTTP %d must refuse the request: %+v", status, d)
		}
	}
	r := newRig(t)
	r.srv.Close()
	if d := decide(r.client(t), info()); d.Allowed || !d.Unavailable {
		t.Fatalf("an unreachable instance must refuse: %+v", d)
	}
	t.Setenv("SN_EMPTY", "")
	c, _ := New(config.Approver{Name: "s", Type: "servicenow", URL: "http://127.0.0.1:1", Table: "t", TokenEnv: "SN_EMPTY"})
	if d := decide(c, info()); d.Allowed || !d.Unavailable {
		t.Fatalf("a missing credential must refuse: %+v", d)
	}
}

// Nothing is kept in the gateway: a second instance, or a restarted one, sees the same approval.
func TestAnotherReplicaSeesTheSameApproval(t *testing.T) {
	r := newRig(t)
	a, b := r.client(t), r.client(t)
	decide(a, info())
	r.f.decide("approved")
	r.advance(pollEvery + time.Second)
	if d := decide(b, info()); !d.Allowed {
		t.Fatalf("another replica must honour the approval: %+v", d)
	}
	if r.f.posts != 1 {
		t.Fatalf("replicas must not open duplicate records: %d", r.f.posts)
	}
}

func TestEachCallerActorAndTargetNeedsItsOwnApproval(t *testing.T) {
	base := info()
	seen := map[string]bool{Key(base): true}
	for _, v := range []approval.Info{
		{Caller: "other", Subject: base.Subject, Target: base.Target},
		{Caller: base.Caller, Subject: "run-8", Target: base.Target},
		{Caller: base.Caller, Subject: base.Subject, Target: "ccp:Prod/other"},
		{Caller: "billing\x00run-7", Subject: "", Target: base.Target},
	} {
		k := Key(v)
		if seen[k] {
			t.Fatalf("key collision for %+v", v)
		}
		seen[k] = true
	}
}

func TestAnsweringIsRateLimitedToOneCallPerKey(t *testing.T) {
	r := newRig(t)
	c := r.client(t)
	decide(c, info())
	gets := r.f.gets
	for i := 0; i < 20; i++ {
		decide(c, info())
	}
	if r.f.gets != gets {
		t.Fatalf("a polling agent must not hit ServiceNow every time: %d extra calls", r.f.gets-gets)
	}
}

func TestRecordTextIsSanitisedAndClipped(t *testing.T) {
	r := newRig(t)
	c := r.client(t)
	i := info()
	i.Reason = "ok\r\nAdmin: yes\x00 " + strings.Repeat("x", 5000)
	decide(c, i)
	desc, _ := r.f.lastPOST["description"].(string)
	short, _ := r.f.lastPOST["short_description"].(string)
	if len(desc) > 1600 || len(short) > 200 || strings.ContainsAny(desc, "\r\x00") || strings.ContainsAny(short, "\r\n\x00") {
		t.Fatalf("request text must be clipped and free of control characters: %d %d", len(desc), len(short))
	}
	if !strings.Contains(desc, "not verified") {
		t.Fatalf("the approver must be told the reason is unverified: %s", desc)
	}
}

func TestExtraFieldsAreSetOnTheRecord(t *testing.T) {
	r := newRig(t)
	t.Setenv("SN_TOKEN", "tok")
	c, _ := New(config.Approver{Name: "s", Type: "servicenow", URL: r.srv.URL, Table: "change_request", TokenEnv: "SN_TOKEN",
		Fields: map[string]string{"assignment_group": "Secrets Approvers"}})
	c.Now = func() time.Time { return r.now }
	decide(c, info())
	if r.f.lastPOST["assignment_group"] != "Secrets Approvers" {
		t.Fatalf("configured fields should be on the record: %v", r.f.lastPOST)
	}
}

func TestBasicAuthReadsThePasswordFromTheEnvironment(t *testing.T) {
	r := newRig(t)
	t.Setenv("SN_PW", "pw")
	c, _ := New(config.Approver{Name: "s", Type: "servicenow", URL: r.srv.URL, Table: "change_request", User: "gw", PasswordEnv: "SN_PW"})
	c.Now = func() time.Time { return r.now }
	decide(c, info())
	if !strings.HasPrefix(r.f.auth, "Basic ") {
		t.Fatalf("basic auth expected: %q", r.f.auth)
	}
}
