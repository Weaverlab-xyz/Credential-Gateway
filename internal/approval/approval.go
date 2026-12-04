// Package approval lets a human approve a request for a sensitive credential before an agent
// gets it. A request that needs approval is refused and recorded as pending; an approver in the
// console grants it for a limited time, and the caller's next request goes through.
//
// State is in memory and per gateway instance: a restart forgets every grant (it fails closed),
// and in a fleet the approver and the caller must reach the same instance. Approvals are a
// single-instance feature for now.
package approval

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"sort"
	"sync"
	"time"
)

// Shared is the process-wide store. It outlives configuration reloads, so pending requests and
// grants survive a reload.
var Shared = New()

// Limits that keep the store from growing without bound.
const (
	pendingLife  = time.Hour
	maxPending   = 200
	maxGrants    = 1000
	MaxGrantLife = 24 * time.Hour
)

// Info describes a request that needs approval. Fields are for the approver to read.
type Info struct {
	Caller  string `json:"caller"`
	Subject string `json:"subject,omitempty"` // the verified actor, when there is one
	Target  string `json:"target"`            // "connector:<name>" or "ccp:<safe>/<object>"
	Reason  string `json:"reason,omitempty"`  // what the client said it wants it for (unchecked)
	Policy  Policy `json:"-"`
}

// Policy is the approval rule of a connector or CCP account.
type Policy struct {
	GrantTTL time.Duration // longest a grant may last; default 15 minutes
	Uses     int           // 0 = unlimited within the time
}

// Pending is a request waiting for a decision.
type Pending struct {
	ID      string    `json:"id"`
	Info    Info      `json:"info"`
	Created time.Time `json:"created"`
	MaxTTL  string    `json:"max_grant"`
	maxTTL  time.Duration
	uses    int
}

// Grant is an approval that is in force.
type Grant struct {
	ID       string    `json:"id"`
	Info     Info      `json:"info"`
	Approver string    `json:"approver"`
	Expires  time.Time `json:"expires"`
	UsesLeft int       `json:"uses_left,omitempty"` // 0 = unlimited
	key      string
	limited  bool
}

// Decision is the answer to Check.
type Decision struct {
	Allowed   bool
	GrantID   string
	Approver  string
	PendingID string // when !Allowed: the request an approver can act on
	Full      bool   // when !Allowed: too many requests are waiting, none was recorded
	// From an external approver:
	Denied      bool   // when !Allowed: the approver rejected the request (PendingID names it)
	Unavailable bool   // when !Allowed: the approver could not be asked; the request is refused, never allowed
	Detail      string // when Unavailable: why, without secrets
}

// Store holds pending requests and grants.
type Store struct {
	// Now is the clock (tests set it).
	Now func() time.Time

	mu      sync.Mutex
	pending map[string]*Pending // by id
	byKey   map[string]string   // key -> pending id, so a polling agent does not create many
	grants  map[string]*Grant   // by key
}

func New() *Store {
	return &Store{pending: map[string]*Pending{}, byKey: map[string]string{}, grants: map[string]*Grant{}}
}

func (s *Store) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

func keyOf(i Info) string { return i.Caller + "\x00" + i.Subject + "\x00" + i.Target }

func newID() string {
	b := make([]byte, 6)
	if _, err := rand.Read(b); err != nil {
		panic("no randomness available: " + err.Error())
	}
	return hex.EncodeToString(b)
}

func (s *Store) sweep(now time.Time) {
	for k, g := range s.grants {
		if !now.Before(g.Expires) {
			delete(s.grants, k)
		}
	}
	for id, p := range s.pending {
		if now.Sub(p.Created) > pendingLife {
			delete(s.pending, id)
			delete(s.byKey, keyOf(p.Info))
		}
	}
}

// Approver decides whether a request may proceed. *Store holds the decision in this gateway's memory;
// an external approver (internal/approval/servicenow) holds it in another system, so it works across
// replicas and restarts. An implementation must never allow a request it could not check.
type Approver interface {
	Decide(ctx context.Context, info Info) Decision
}

// Decide makes the in-memory store an Approver.
func (s *Store) Decide(_ context.Context, info Info) Decision { return s.Check(info) }

// Check decides whether the request may proceed. With a grant in force it is allowed (and a
// limited grant is used up); otherwise the request is recorded as pending, once per caller and
// target, and the decision names it.
func (s *Store) Check(info Info) Decision {
	now := s.now()
	key := keyOf(info)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sweep(now)
	if g, ok := s.grants[key]; ok {
		if g.limited {
			g.UsesLeft--
			if g.UsesLeft <= 0 {
				delete(s.grants, key)
			}
		}
		return Decision{Allowed: true, GrantID: g.ID, Approver: g.Approver}
	}
	if id, ok := s.byKey[key]; ok {
		if p := s.pending[id]; p != nil {
			if info.Reason != "" {
				p.Info.Reason = info.Reason
			}
			return Decision{PendingID: id}
		}
	}
	if len(s.pending) >= maxPending {
		return Decision{Full: true}
	}
	ttl := info.Policy.GrantTTL
	if ttl <= 0 {
		ttl = 15 * time.Minute
	}
	if ttl > MaxGrantLife {
		ttl = MaxGrantLife
	}
	p := &Pending{ID: newID(), Info: info, Created: now, maxTTL: ttl, MaxTTL: ttl.String(), uses: info.Policy.Uses}
	s.pending[p.ID] = p
	s.byKey[key] = p.ID
	return Decision{PendingID: p.ID}
}

// ErrNotFound means there is no such pending request or grant (it may have expired).
var ErrNotFound = errors.New("no such pending request")

// Approve turns a pending request into a grant that lasts ttl (at most the policy's maximum; zero
// means the maximum). who is the approver's identity, for the audit log.
func (s *Store) Approve(id, who string, ttl time.Duration) (Grant, error) {
	now := s.now()
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sweep(now)
	p, ok := s.pending[id]
	if !ok {
		return Grant{}, ErrNotFound
	}
	if ttl <= 0 || ttl > p.maxTTL {
		ttl = p.maxTTL
	}
	if len(s.grants) >= maxGrants {
		return Grant{}, errors.New("too many active grants; revoke some first")
	}
	delete(s.pending, id)
	delete(s.byKey, keyOf(p.Info))
	g := &Grant{ID: newID(), Info: p.Info, Approver: who, Expires: now.Add(ttl), key: keyOf(p.Info)}
	if p.uses > 0 {
		g.limited, g.UsesLeft = true, p.uses
	}
	s.grants[g.key] = g
	return *g, nil
}

// Deny discards a pending request. The agent's next request creates a new one.
func (s *Store) Deny(id string) (Info, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, ok := s.pending[id]
	if !ok {
		return Info{}, ErrNotFound
	}
	delete(s.pending, id)
	delete(s.byKey, keyOf(p.Info))
	return p.Info, nil
}

// Revoke ends a grant before it expires.
func (s *Store) Revoke(id string) (Info, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for k, g := range s.grants {
		if g.ID == id {
			delete(s.grants, k)
			return g.Info, nil
		}
	}
	return Info{}, ErrNotFound
}

// Snapshot lists what is waiting and what is in force, oldest first.
func (s *Store) Snapshot() (pending []Pending, grants []Grant) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sweep(s.now())
	for _, p := range s.pending {
		pending = append(pending, *p)
	}
	for _, g := range s.grants {
		grants = append(grants, *g)
	}
	sort.Slice(pending, func(i, j int) bool { return pending[i].Created.Before(pending[j].Created) })
	sort.Slice(grants, func(i, j int) bool { return grants[i].Expires.Before(grants[j].Expires) })
	return pending, grants
}

// Counts reports how many requests wait and how many grants are in force (for metrics).
func (s *Store) Counts() (pending, grants int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sweep(s.now())
	return len(s.pending), len(s.grants)
}

// Resolve asks the approver a connector or account names, or the in-memory store (store, or Shared when
// nil) when it names none. A name that is not configured refuses the request: it is never allowed.
func Resolve(ctx context.Context, store *Store, external map[string]Approver, name string, info Info) Decision {
	if name == "" {
		if store == nil {
			store = Shared
		}
		return store.Check(info)
	}
	a, ok := external[name]
	if !ok || a == nil {
		return Decision{Unavailable: true, Detail: "approver " + name + " is not configured"}
	}
	return a.Decide(ctx, info)
}

// RevokeCaller drops every grant and pending request of a caller, so disabling or expiring a caller does
// not leave its approvals to come back to life when it is enabled again. It returns how many it dropped.
func (s *Store) RevokeCaller(caller string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for k, g := range s.grants {
		if g.Info.Caller == caller {
			delete(s.grants, k)
			n++
		}
	}
	for id, p := range s.pending {
		if p.Info.Caller == caller {
			delete(s.pending, id)
			delete(s.byKey, keyOf(p.Info))
			n++
		}
	}
	return n
}
