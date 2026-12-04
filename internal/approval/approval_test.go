package approval

import (
	"errors"
	"testing"
	"time"
)

func store() (*Store, *time.Time) {
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	s := New()
	s.Now = func() time.Time { return now }
	return s, &now
}

var req = Info{Caller: "agents", Subject: "run-1", Target: "ccp:Prod/db", Reason: "reconcile", Policy: Policy{GrantTTL: 10 * time.Minute}}

func TestARequestWaitsUntilSomeoneApprovesIt(t *testing.T) {
	s, _ := store()
	d := s.Check(req)
	if d.Allowed || d.PendingID == "" {
		t.Fatalf("first request must be refused and recorded: %+v", d)
	}
	if d2 := s.Check(req); d2.PendingID != d.PendingID {
		t.Fatalf("a polling agent must not create a new pending request each time: %q vs %q", d2.PendingID, d.PendingID)
	}
	if p, _ := s.Snapshot(); len(p) != 1 || p[0].Info.Reason != "reconcile" {
		t.Fatalf("pending: %+v", p)
	}
	g, err := s.Approve(d.PendingID, "alice", 0)
	if err != nil || g.Approver != "alice" {
		t.Fatalf("approve: %+v %v", g, err)
	}
	if d := s.Check(req); !d.Allowed || d.Approver != "alice" {
		t.Fatalf("after approval the request goes through: %+v", d)
	}
}

func TestAGrantEndsOnTimeAndIsCappedByPolicy(t *testing.T) {
	s, now := store()
	d := s.Check(req)
	g, _ := s.Approve(d.PendingID, "alice", 24*time.Hour) // asks for more than the 10m policy allows
	if want := now.Add(10 * time.Minute); !g.Expires.Equal(want) {
		t.Fatalf("a grant is capped by the policy: expires %v, want %v", g.Expires, want)
	}
	*now = now.Add(10*time.Minute - time.Second)
	if !s.Check(req).Allowed {
		t.Fatal("still in force just before it ends")
	}
	*now = now.Add(2 * time.Second)
	if s.Check(req).Allowed {
		t.Fatal("an expired grant must not allow anything")
	}
}

func TestGrantsAreSpecificToCallerActorAndTarget(t *testing.T) {
	s, _ := store()
	d := s.Check(req)
	_, _ = s.Approve(d.PendingID, "alice", 0)
	for name, other := range map[string]Info{
		"another run of the agent": {Caller: "agents", Subject: "run-2", Target: req.Target},
		"another caller":           {Caller: "other", Subject: "run-1", Target: req.Target},
		"another target":           {Caller: "agents", Subject: "run-1", Target: "ccp:Prod/other"},
	} {
		if s.Check(other).Allowed {
			t.Fatalf("a grant for one request must not cover %s", name)
		}
	}
}

func TestLimitedUseGrantIsUsedUp(t *testing.T) {
	s, _ := store()
	r := req
	r.Policy.Uses = 2
	d := s.Check(r)
	_, _ = s.Approve(d.PendingID, "alice", 0)
	for i := 1; i <= 2; i++ {
		if !s.Check(r).Allowed {
			t.Fatalf("use %d of 2 was granted", i)
		}
	}
	if s.Check(r).Allowed {
		t.Fatal("the third use needs a new approval")
	}
}

func TestDenyRevokeAndUnknownIDs(t *testing.T) {
	s, _ := store()
	d := s.Check(req)
	if _, err := s.Deny(d.PendingID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Approve(d.PendingID, "alice", 0); !errors.Is(err, ErrNotFound) {
		t.Fatalf("a denied request cannot be approved: %v", err)
	}
	d = s.Check(req)
	g, _ := s.Approve(d.PendingID, "alice", 0)
	if !s.Check(req).Allowed {
		t.Fatal("approved")
	}
	if _, err := s.Revoke(g.ID); err != nil {
		t.Fatal(err)
	}
	if s.Check(req).Allowed {
		t.Fatal("a revoked grant stops working at once")
	}
	if _, err := s.Revoke("nope"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unknown grant: %v", err)
	}
}

func TestPendingRequestsExpireAndAreBounded(t *testing.T) {
	s, now := store()
	d := s.Check(req)
	*now = now.Add(2 * time.Hour)
	if p, _ := s.Snapshot(); len(p) != 0 {
		t.Fatal("a request nobody answered for an hour is dropped")
	}
	if _, err := s.Approve(d.PendingID, "alice", 0); !errors.Is(err, ErrNotFound) {
		t.Fatalf("approving a stale request: %v", err)
	}
	for i := 0; i < maxPending; i++ {
		s.Check(Info{Caller: "c", Subject: string(rune('a'+i%26)) + string(rune(i)), Target: "t"})
	}
	if d := s.Check(Info{Caller: "x", Target: "overflow"}); d.Allowed || !d.Full {
		t.Fatalf("beyond the cap nothing more is recorded: %+v", d)
	}
}

// Disabling or expiring a caller must not leave its approvals to come back when it is enabled again.
func TestRevokeCallerDropsItsGrantsAndPending(t *testing.T) {
	s, _ := store()
	pending := s.Check(Info{Caller: "a", Subject: "x", Target: "ccp:S/o", Policy: Policy{GrantTTL: time.Minute}})
	if _, err := s.Approve(pending.PendingID, "alice", 0); err != nil {
		t.Fatal(err)
	}
	s.Check(Info{Caller: "a", Subject: "y", Target: "ccp:S/o"})
	s.Check(Info{Caller: "b", Subject: "x", Target: "ccp:S/o"})
	if n := s.RevokeCaller("a"); n != 2 {
		t.Fatalf("dropped %d, want 2 (one grant, one pending)", n)
	}
	if d := s.Check(Info{Caller: "a", Subject: "x", Target: "ccp:S/o"}); d.Allowed {
		t.Fatal("a revoked caller's grant must be gone")
	}
	if p, g := s.Counts(); g != 0 || p != 2 { // the new request of a, and b's
		t.Fatalf("pending %d granted %d", p, g)
	}
}
