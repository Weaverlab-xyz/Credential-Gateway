// Package rolestore keeps which people hold which console role when an access manager such as Entitle
// assigns them, in a small JSON file the gateway rewrites atomically. It is state of one gateway: replicas
// do not share it.
package rolestore

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// The console roles an assignment can name.
const (
	Reader        = "reader"
	Approver      = "approver"
	Administrator = "administrator"
)

// ValidRole reports whether r is one of the console roles.
func ValidRole(r string) bool { return r == Reader || r == Approver || r == Administrator }

const (
	maxActors    = 10000
	maxIDLen     = 254
	maxNameLen   = 200
	seenInterval = time.Hour // how often a sign-in rewrites the file just to move last_used
	fileVersion  = 1
)

// Actor is a person the gateway knows.
type Actor struct {
	ID       string               `json:"id"`
	Name     string               `json:"name,omitempty"`
	Email    string               `json:"email,omitempty"`
	LastUsed time.Time            `json:"last_used,omitempty"`
	Roles    map[string]time.Time `json:"roles,omitempty"` // role -> when it was granted
}

type fileData struct {
	Version int               `json:"version"`
	Actors  map[string]*Actor `json:"actors"`
}

// Store holds the assignments.
type Store struct {
	path   string
	maxAge time.Duration // 0 = assignments do not expire by age
	// Now is the clock (tests set it).
	Now func() time.Time

	mu sync.Mutex
	d  fileData
}

// ErrBadID means an identifier is empty, too long, or has control characters.
var ErrBadID = errors.New("the identifier is empty, too long, or has a control character")

// ErrFull means the store holds as many people as it may.
var ErrFull = errors.New("too many people are recorded; remove some first")

// Normalize cleans an identifier. Email addresses are not case sensitive; any other identifier (an
// identity provider's subject, say) is kept exactly.
func Normalize(id string) (string, error) {
	id = strings.TrimSpace(id)
	if id == "" || len(id) > maxIDLen || strings.ContainsFunc(id, func(r rune) bool { return r < 32 || r == 127 }) {
		return "", ErrBadID
	}
	if strings.Contains(id, "@") {
		id = strings.ToLower(id)
	}
	return id, nil
}

// SetMaxAge changes the age limit of assignments (0 = none) without reopening the file.
func (s *Store) SetMaxAge(d time.Duration) {
	s.mu.Lock()
	s.maxAge = d
	s.mu.Unlock()
}

// Open loads the file, or starts empty if it does not exist yet. maxAge, when above zero, makes
// assignments older than it stop counting, as a backstop if the access manager never revokes.
func Open(path string, maxAge time.Duration) (*Store, error) {
	s := &Store{path: path, maxAge: maxAge, d: fileData{Version: fileVersion, Actors: map[string]*Actor{}}}
	b, err := os.ReadFile(path) //nolint:gosec // operator-supplied path
	switch {
	case errors.Is(err, os.ErrNotExist):
		return s, nil
	case err != nil:
		return nil, fmt.Errorf("role assignments %s: %w", path, err)
	}
	if err := json.Unmarshal(b, &s.d); err != nil {
		return nil, fmt.Errorf("role assignments %s are not readable (fix or remove the file): %w", path, err)
	}
	if s.d.Actors == nil {
		s.d.Actors = map[string]*Actor{}
	}
	for id, a := range s.d.Actors {
		a.ID = id
		for r := range a.Roles {
			if !ValidRole(r) {
				delete(a.Roles, r)
			}
		}
	}
	return s, nil
}

func (s *Store) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

// save writes the file atomically: a crash leaves the old file or the new one, never half of one.
func (s *Store) save() error {
	b, err := json.MarshalIndent(s.d, "", "  ")
	if err != nil {
		return err
	}
	dir := filepath.Dir(s.path)
	tmp, err := os.CreateTemp(dir, ".console-roles-*")
	if err != nil {
		return fmt.Errorf("cannot write the role assignments: %w", err)
	}
	name := tmp.Name()
	_ = os.Chmod(name, 0o600)
	if _, err := tmp.Write(b); err != nil {
		_ = tmp.Close()
		_ = os.Remove(name)
		return fmt.Errorf("cannot write the role assignments: %w", err)
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(name)
		return fmt.Errorf("cannot write the role assignments: %w", err)
	}
	if err := os.Rename(name, s.path); err != nil {
		_ = os.Remove(name)
		return fmt.Errorf("cannot write the role assignments: %w", err)
	}
	return nil
}

// Writable reports whether the file can be written, without changing it.
func (s *Store) Writable() error {
	tmp, err := os.CreateTemp(filepath.Dir(s.path), ".console-roles-check-*")
	if err != nil {
		return fmt.Errorf("the role assignments cannot be stored: %w", err)
	}
	name := tmp.Name()
	_ = tmp.Close()
	return os.Remove(name)
}

// active is the roles of an actor that still count.
func (s *Store) active(a *Actor, now time.Time) []string {
	var out []string
	for r, at := range a.Roles {
		if s.maxAge > 0 && now.Sub(at) >= s.maxAge {
			continue
		}
		out = append(out, r)
	}
	sort.Strings(out)
	return out
}

// Actors lists everyone, by identifier, with only the roles that still count.
func (s *Store) Actors() []Actor {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	out := make([]Actor, 0, len(s.d.Actors))
	for id, a := range s.d.Actors {
		c := Actor{ID: id, Name: a.Name, Email: a.Email, LastUsed: a.LastUsed, Roles: map[string]time.Time{}}
		for _, r := range s.active(a, now) {
			c.Roles[r] = a.Roles[r]
		}
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// RolesOf returns the roles held by a person who may be known by any of ids (their subject, their
// email). Empty identifiers are skipped.
func (s *Store) RolesOf(ids ...string) []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	seen := map[string]bool{}
	for _, raw := range ids {
		id, err := Normalize(raw)
		if err != nil {
			continue
		}
		if a, ok := s.d.Actors[id]; ok {
			for _, r := range s.active(a, now) {
				seen[r] = true
			}
		}
	}
	out := make([]string, 0, len(seen))
	for r := range seen {
		out = append(out, r)
	}
	sort.Strings(out)
	return out
}

func (s *Store) actor(id string, create bool) (*Actor, error) {
	if a, ok := s.d.Actors[id]; ok {
		return a, nil
	}
	if !create {
		return nil, nil
	}
	if len(s.d.Actors) >= maxActors && !s.evictIdle() {
		return nil, ErrFull
	}
	a := &Actor{ID: id, Roles: map[string]time.Time{}}
	if strings.Contains(id, "@") {
		a.Email = id
	}
	s.d.Actors[id] = a
	return a, nil
}

// evictIdle makes room by forgetting the person who signed in longest ago and holds no role. People who
// merely signed in are only recorded so an access manager can list them; they must not fill the store.
func (s *Store) evictIdle() bool {
	var oldest *Actor
	for _, a := range s.d.Actors {
		if len(a.Roles) == 0 && (oldest == nil || a.LastUsed.Before(oldest.LastUsed)) {
			oldest = a
		}
	}
	if oldest == nil {
		return false
	}
	delete(s.d.Actors, oldest.ID)
	return true
}

// Create records a person with no role yet (so an access manager can list them and grant one).
func (s *Store) Create(id, name, email string) error {
	id, err := Normalize(id)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	_, existed := s.d.Actors[id]
	a, err := s.actor(id, true)
	if err != nil {
		return err
	}
	changed := !existed
	if n := clip(name, maxNameLen); n != "" && n != a.Name {
		a.Name, changed = n, true
	}
	if e := clip(strings.ToLower(email), maxIDLen); e != "" && e != a.Email {
		a.Email, changed = e, true
	}
	if !changed {
		return nil
	}
	return s.saveOrUndo(id, existed, a)
}

// Give grants a role. It reports whether anything changed: granting a role someone has is a no-op,
// and does not move the time it was granted.
func (s *Store) Give(id, role string) (bool, error) {
	if !ValidRole(role) {
		return false, fmt.Errorf("%q is not a console role", role)
	}
	id, err := Normalize(id)
	if err != nil {
		return false, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	_, existed := s.d.Actors[id]
	a, err := s.actor(id, true)
	if err != nil {
		return false, err
	}
	if at, has := a.Roles[role]; has && (s.maxAge <= 0 || s.now().Sub(at) < s.maxAge) {
		return false, nil
	}
	if a.Roles == nil {
		a.Roles = map[string]time.Time{}
	}
	prev, had := a.Roles[role]
	a.Roles[role] = s.now()
	if err := s.save(); err != nil {
		if had {
			a.Roles[role] = prev
		} else {
			delete(a.Roles, role)
		}
		if !existed {
			delete(s.d.Actors, id)
		}
		return false, err
	}
	return true, nil
}

// Revoke removes a role and reports whether the person had it.
func (s *Store) Revoke(id, role string) (bool, error) {
	if !ValidRole(role) {
		return false, fmt.Errorf("%q is not a console role", role)
	}
	id, err := Normalize(id)
	if err != nil {
		return false, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	a, _ := s.actor(id, false)
	if a == nil {
		return false, nil
	}
	at, has := a.Roles[role]
	if !has {
		return false, nil
	}
	delete(a.Roles, role)
	if err := s.save(); err != nil {
		a.Roles[role] = at
		return false, err
	}
	return true, nil
}

// Delete removes a person and every role they hold. It reports whether they were there.
func (s *Store) Delete(id string) (bool, error) {
	id, err := Normalize(id)
	if err != nil {
		return false, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	a, ok := s.d.Actors[id]
	if !ok {
		return false, nil
	}
	delete(s.d.Actors, id)
	if err := s.save(); err != nil {
		s.d.Actors[id] = a
		return false, err
	}
	return true, nil
}

// Seen records that a person signed in, so an access manager can list them. It rewrites the file at most
// once an hour per person, and never makes a sign-in fail.
func (s *Store) Seen(id, name, email string) {
	id, err := Normalize(id)
	if err != nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	a, ok := s.d.Actors[id]
	if ok && now.Sub(a.LastUsed) < seenInterval {
		return
	}
	existed := ok
	a, err = s.actor(id, true)
	if err != nil {
		return
	}
	prev := *a
	a.LastUsed = now
	if n := clip(name, maxNameLen); n != "" {
		a.Name = n
	}
	if e := clip(strings.ToLower(email), maxIDLen); e != "" {
		a.Email = e
	}
	if s.save() != nil { // best effort: a sign-in does not depend on it
		if existed {
			*a = prev
		} else {
			delete(s.d.Actors, id)
		}
	}
}

func (s *Store) saveOrUndo(id string, existed bool, a *Actor) error {
	if err := s.save(); err != nil {
		if !existed {
			delete(s.d.Actors, id)
		}
		return err
	}
	return nil
}

func clip(s string, max int) string {
	s = strings.Map(func(r rune) rune {
		if r < 32 || r == 127 {
			return -1
		}
		return r
	}, strings.TrimSpace(s))
	if len(s) > max {
		s = s[:max]
	}
	return s
}
