package app

import (
	"context"
	"fmt"
	"sort"
	"sync"
	"time"

	"github.com/Weaverlab-xyz/Credential-Gateway/internal/approval"
	"github.com/Weaverlab-xyz/Credential-Gateway/internal/audit"
	"github.com/Weaverlab-xyz/Credential-Gateway/internal/provider"
	"github.com/Weaverlab-xyz/Credential-Gateway/internal/proxy"
)

// secretTarget is one Safe secret a caller may use.
type secretTarget struct {
	provider string
	ref      provider.Ref
}

// secretsFor lists the Safe secrets a caller is allowed to use: those of every connector and CCP
// account that names it.
func (st *State) secretsFor(caller string) []secretTarget {
	has := func(names []string) bool {
		for _, n := range names {
			if n == caller {
				return true
			}
		}
		return false
	}
	var out []secretTarget
	for _, c := range st.Conns.All() {
		if has(c.Callers) {
			out = append(out, secretTarget{c.Provider, provider.Ref(c.Ref)})
		}
	}
	for _, a := range st.Cfg.Accounts {
		if has(a.Callers) {
			out = append(out, secretTarget{a.Provider, provider.Ref(a.Ref)})
		}
	}
	return out
}

// RevokeCaller takes back what a caller could have been handed: it drops the cached value of every
// secret the caller may use (zeroing it) and revokes the dynamic-secret leases among them, so a
// credential already given to the caller stops working where the destination lets a lease be
// revoked. It returns how many secrets had a value. why goes in the audit log.
//
// The cache and leases are shared by everyone who uses a secret, so other callers of the same
// secrets get a fresh value (a new lease) on their next request. Leases the destination cannot
// revoke (for example AWS STS credentials) simply expire.
func (a *App) RevokeCaller(caller, why string) int {
	return a.revokeIn(a.State(), caller, why)
}

func (a *App) revokeIn(st *State, caller, why string) int {
	if st == nil {
		return 0
	}
	n := 0
	closed := proxy.CloseTunnels(caller) // a tunnel opened earlier keeps its identity: end it now
	for _, t := range st.secretsFor(caller) {
		if st.Broker.Revoke(t.provider, t.ref) {
			n++
		}
	}
	approvals := approval.Shared.RevokeCaller(caller)
	a.Audit.Log(audit.Event{Kind: "revoke", Outcome: "ok", Caller: caller,
		Detail: fmt.Sprintf("%s: dropped %d cached secret(s) and revoked their leases; closed %d open tunnel(s); dropped %d approval(s) held here", why, n, closed, approvals)})
	return n
}

// expiryTracker remembers which expired callers were already revoked, so each is revoked once.
type expiryTracker struct {
	mu   sync.Mutex
	done map[string]bool
}

func (t *expiryTracker) first(key string) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.done == nil {
		t.done = map[string]bool{}
	}
	if t.done[key] {
		return false
	}
	t.done[key] = true
	return true
}

// SweepExpired revokes the secrets of every caller whose time window has just ended. It is safe to
// call as often as you like: each expiry is handled once.
func (a *App) SweepExpired(now time.Time) {
	st := a.State()
	if st == nil {
		return
	}
	var names []string
	for i := range st.Cfg.Callers {
		c := &st.Cfg.Callers[i]
		if c.Inactive(now) == "expired" && a.expired.first(c.Name+"|"+c.Expires) {
			names = append(names, c.Name)
		}
	}
	sort.Strings(names)
	for _, n := range names {
		a.revokeIn(st, n, "caller expired")
	}
}

// WatchExpiry revokes a time-boxed caller's secrets when its window ends, checking every interval,
// so that access given for a job is taken back with the job. It returns when ctx ends.
func (a *App) WatchExpiry(ctx context.Context, every time.Duration) {
	go func() {
		t := time.NewTicker(every)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case now := <-t.C:
				a.SweepExpired(now)
			}
		}
	}()
}
