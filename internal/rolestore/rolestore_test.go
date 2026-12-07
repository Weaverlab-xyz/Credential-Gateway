package rolestore

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

func open(t *testing.T, maxAge time.Duration) (*Store, string, *time.Time) {
	t.Helper()
	p := filepath.Join(t.TempDir(), "console-roles.json")
	s, err := Open(p, maxAge)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	s.Now = func() time.Time { return now }
	return s, p, &now
}

func TestGiveAndRevokeAreIdempotent(t *testing.T) {
	s, _, _ := open(t, 0)
	if ch, err := s.Give("Ann@Example.com", Reader); !ch || err != nil {
		t.Fatalf("first grant: %v %v", ch, err)
	}
	if ch, _ := s.Give("ann@example.com", Reader); ch {
		t.Fatal("granting a role someone has changes nothing (email is case-insensitive)")
	}
	if got := s.RolesOf("ann@example.com"); len(got) != 1 || got[0] != Reader {
		t.Fatalf("roles %v", got)
	}
	if ch, _ := s.Revoke("ann@example.com", Reader); !ch {
		t.Fatal("revoking a held role changes it")
	}
	if ch, err := s.Revoke("ann@example.com", Reader); ch || err != nil {
		t.Fatalf("revoking twice is a no-op: %v %v", ch, err)
	}
	if got := s.RolesOf("ann@example.com"); len(got) != 0 {
		t.Fatalf("roles %v", got)
	}
}

func TestEitherIdentifierFindsThePerson(t *testing.T) {
	s, _, _ := open(t, 0)
	_, _ = s.Give("00u1AbC", Approver) // an IdP subject: case is kept
	_, _ = s.Give("bob@example.com", Reader)
	if got := s.RolesOf("00u1AbC", "bob@example.com"); len(got) != 2 {
		t.Fatalf("a person known by subject and by email holds both: %v", got)
	}
	if got := s.RolesOf("00u1abc"); len(got) != 0 {
		t.Fatalf("a subject is matched exactly: %v", got)
	}
	if got := s.RolesOf("", "nobody@example.com"); len(got) != 0 {
		t.Fatalf("strangers hold nothing: %v", got)
	}
}

func TestAssignmentsSurviveARestartAndTheFileIsPrivate(t *testing.T) {
	s, p, _ := open(t, 0)
	_, _ = s.Give("ann@example.com", Administrator)
	s2, err := Open(p, 0)
	if err != nil {
		t.Fatal(err)
	}
	if got := s2.RolesOf("ann@example.com"); len(got) != 1 || got[0] != Administrator {
		t.Fatalf("after reopening: %v", got)
	}
	if runtime.GOOS != "windows" {
		if fi, _ := os.Stat(p); fi.Mode().Perm() != 0o600 {
			t.Fatalf("file mode %v", fi.Mode())
		}
	}
	entries, _ := os.ReadDir(filepath.Dir(p))
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".console-roles-") {
			t.Fatalf("a temporary file was left behind: %s", e.Name())
		}
	}
}

func TestAnUnreadableFileStopsTheGatewayRatherThanLosingAssignments(t *testing.T) {
	p := filepath.Join(t.TempDir(), "console-roles.json")
	if err := os.WriteFile(p, []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(p, 0); err == nil || !strings.Contains(err.Error(), "not readable") {
		t.Fatalf("a damaged file must be reported, not replaced: %v", err)
	}
}

func TestUnknownRolesInTheFileAreIgnored(t *testing.T) {
	p := filepath.Join(t.TempDir(), "console-roles.json")
	if err := os.WriteFile(p, []byte(`{"version":1,"actors":{"x@example.com":{"roles":{"root":"2026-01-01T00:00:00Z","reader":"2026-01-01T00:00:00Z"}}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := Open(p, 0)
	if err != nil {
		t.Fatal(err)
	}
	if got := s.RolesOf("x@example.com"); len(got) != 1 || got[0] != Reader {
		t.Fatalf("only known roles count: %v", got)
	}
}

func TestMaxAgeIsABackstop(t *testing.T) {
	s, _, now := open(t, 24*time.Hour)
	_, _ = s.Give("ann@example.com", Approver)
	*now = now.Add(23 * time.Hour)
	if len(s.RolesOf("ann@example.com")) != 1 {
		t.Fatal("still counts inside the age")
	}
	*now = now.Add(2 * time.Hour)
	if len(s.RolesOf("ann@example.com")) != 0 {
		t.Fatal("an old assignment must stop counting")
	}
	if got := s.Actors(); len(got) != 1 || len(got[0].Roles) != 0 {
		t.Fatalf("listing must not show expired roles: %+v", got)
	}
	if ch, _ := s.Give("ann@example.com", Approver); !ch {
		t.Fatal("granting again after it expired is a change")
	}
}

func TestIdentifiersAreValidated(t *testing.T) {
	s, _, _ := open(t, 0)
	for _, id := range []string{"", "   ", "a\nb", "a\x00b", strings.Repeat("x", 300)} {
		if _, err := s.Give(id, Reader); !errors.Is(err, ErrBadID) {
			t.Fatalf("%q: %v", id, err)
		}
	}
	if _, err := s.Give("ann@example.com", "root"); err == nil {
		t.Fatal("an unknown role must be refused")
	}
}

func TestTheStoreIsBounded(t *testing.T) {
	s, _, _ := open(t, 0)
	s.d.Actors = map[string]*Actor{}
	for i := 0; i < maxActors; i++ {
		s.d.Actors[strings.Repeat("a", 1)+string(rune('A'+i%26))+time.Duration(i).String()] = &Actor{Roles: map[string]time.Time{Reader: time.Now()}}
	}
	if _, err := s.Give("new@example.com", Reader); !errors.Is(err, ErrFull) {
		t.Fatalf("a full store must refuse new people: %v", err)
	}
	if _, ok := s.d.Actors["new@example.com"]; ok {
		t.Fatal("a refused person must not be left behind")
	}
}

func TestADeleteRemovesEveryRole(t *testing.T) {
	s, _, _ := open(t, 0)
	_, _ = s.Give("ann@example.com", Reader)
	_, _ = s.Give("ann@example.com", Approver)
	if ok, _ := s.Delete("ann@example.com"); !ok {
		t.Fatal("delete")
	}
	if len(s.RolesOf("ann@example.com")) != 0 || len(s.Actors()) != 0 {
		t.Fatal("the person and their roles must be gone")
	}
	if ok, err := s.Delete("ann@example.com"); ok || err != nil {
		t.Fatalf("deleting twice is a no-op: %v %v", ok, err)
	}
}

func TestCreateRecordsAPersonWithoutARole(t *testing.T) {
	s, _, _ := open(t, 0)
	if err := s.Create("New@Example.com", "New Person", ""); err != nil {
		t.Fatal(err)
	}
	a := s.Actors()
	if len(a) != 1 || a[0].ID != "new@example.com" || a[0].Name != "New Person" || a[0].Email != "new@example.com" || len(a[0].Roles) != 0 {
		t.Fatalf("%+v", a)
	}
}

func TestSeenRecordsASignInAtMostOncePerHour(t *testing.T) {
	s, p, now := open(t, 0)
	s.Seen("ann@example.com", "Ann", "ann@example.com")
	fi1, _ := os.Stat(p)
	*now = now.Add(5 * time.Minute)
	s.Seen("ann@example.com", "Ann", "ann@example.com")
	if a := s.Actors(); len(a) != 1 || !a[0].LastUsed.Equal(time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)) {
		t.Fatalf("a second sign-in inside the hour should not rewrite: %+v", a)
	}
	*now = now.Add(2 * time.Hour)
	s.Seen("ann@example.com", "Ann", "ann@example.com")
	if a := s.Actors(); !a[0].LastUsed.After(time.Date(2026, 12, 1, 13, 0, 0, 0, time.UTC)) {
		t.Fatalf("a later sign-in moves last_used: %+v", a)
	}
	_ = fi1
}

func TestAnUnwritableLocationFailsClearlyAndChangesNothing(t *testing.T) {
	s, _, _ := open(t, 0)
	s.path = filepath.Join(t.TempDir(), "no-such-dir", "console-roles.json")
	if err := s.Writable(); err == nil {
		t.Fatal("Writable must notice a missing directory")
	}
	if _, err := s.Give("ann@example.com", Reader); err == nil || !strings.Contains(err.Error(), "cannot write") {
		t.Fatalf("a failed write must say so: %v", err)
	}
	if len(s.RolesOf("ann@example.com")) != 0 || len(s.Actors()) != 0 {
		t.Fatal("a grant that could not be stored must not take effect")
	}
}

func TestConcurrentChangesAreSafe(t *testing.T) {
	s, p, _ := open(t, 0)
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			id := "user" + string(rune('a'+i)) + "@example.com"
			_, _ = s.Give(id, Reader)
			_ = s.RolesOf(id)
			_ = s.Actors()
			if i%2 == 0 {
				_, _ = s.Revoke(id, Reader)
			}
		}(i)
	}
	wg.Wait()
	s2, err := Open(p, 0)
	if err != nil {
		t.Fatalf("the file must always be complete: %v", err)
	}
	n := 0
	for _, a := range s2.Actors() {
		n += len(a.Roles)
	}
	if n != 10 {
		t.Fatalf("10 people should still hold a role, got %d", n)
	}
}

func TestPeopleWithoutARoleAreForgottenToMakeRoom(t *testing.T) {
	s, _, _ := open(t, 0)
	s.d.Actors = map[string]*Actor{}
	base := time.Now()
	for i := 0; i < maxActors; i++ {
		id := "p" + time.Duration(i).String()
		s.d.Actors[id] = &Actor{ID: id, LastUsed: base.Add(time.Duration(i) * time.Second)}
	}
	s.d.Actors["held"] = &Actor{ID: "held", Roles: map[string]time.Time{Reader: base}}
	delete(s.d.Actors, "p0s") // keep the count at the limit with one role holder among the idle
	if ok, err := s.Give("new@example.com", Reader); !ok || err != nil {
		t.Fatalf("a full store of idle sign-ins must make room: %v %v", ok, err)
	}
	if _, ok := s.d.Actors["held"]; !ok {
		t.Fatal("someone holding a role must never be forgotten")
	}
	if len(s.d.Actors) > maxActors {
		t.Fatalf("store grew past its limit: %d", len(s.d.Actors))
	}
}

func TestMaxAgeCanChangeWithoutReopening(t *testing.T) {
	s, _, now := open(t, 0)
	_, _ = s.Give("ann@example.com", Reader)
	*now = now.Add(2 * time.Hour)
	if len(s.RolesOf("ann@example.com")) != 1 {
		t.Fatal("no limit yet")
	}
	s.SetMaxAge(time.Hour)
	if len(s.RolesOf("ann@example.com")) != 0 {
		t.Fatal("the new limit applies at once")
	}
}
