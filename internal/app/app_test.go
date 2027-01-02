package app_test

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Weaverlab-xyz/Credential-Gateway/internal/app"
	"github.com/Weaverlab-xyz/Credential-Gateway/internal/audit"
	"github.com/Weaverlab-xyz/Credential-Gateway/internal/broker"
	"github.com/Weaverlab-xyz/Credential-Gateway/internal/config"
	"github.com/Weaverlab-xyz/Credential-Gateway/internal/metrics"
	"github.com/Weaverlab-xyz/Credential-Gateway/internal/provider"
)

func TestResolvePolicy(t *testing.T) {
	yes, no := true, false
	base := broker.Policy{TTL: 5 * time.Minute, RefreshAhead: 30 * time.Second, Conditional: true}
	cases := map[string]struct {
		over config.CachePolicy
		want broker.Policy
	}{
		"nothing set inherits everything": {config.CachePolicy{}, base},
		"override ttl only":               {config.CachePolicy{TTL: "1m"}, broker.Policy{TTL: time.Minute, RefreshAhead: 30 * time.Second, Conditional: true}},
		"off disables caching":            {config.CachePolicy{TTL: "off"}, broker.Policy{TTL: 0, RefreshAhead: 30 * time.Second, Conditional: true}},
		"conditional can be turned off":   {config.CachePolicy{Conditional: &no}, broker.Policy{TTL: 5 * time.Minute, RefreshAhead: 30 * time.Second}},
		"conditional can be turned on":    {config.CachePolicy{Conditional: &yes}, base},
		"refresh_ahead off":               {config.CachePolicy{RefreshAhead: "off"}, broker.Policy{TTL: 5 * time.Minute, Conditional: true}},
		// inheriting a 30s window under a 20s TTL would refresh on every hit, so it is halved
		"inherited window too long for a short ttl": {config.CachePolicy{TTL: "20s"}, broker.Policy{TTL: 20 * time.Second, RefreshAhead: 10 * time.Second, Conditional: true}},
	}
	for name, tc := range cases {
		got, err := app.ResolvePolicy(base, tc.over)
		if err != nil || got != tc.want {
			t.Errorf("%s: got %+v err=%v, want %+v", name, got, err, tc.want)
		}
	}
	if _, err := app.ResolvePolicy(base, config.CachePolicy{TTL: "bogus"}); err == nil {
		t.Error("an invalid override must be an error")
	}
}

// ---------- reload keeps warm caches ----------

var fetches atomic.Int32

type counting struct{ name string }

func (c counting) Name() string { return c.name }
func (c counting) Type() string { return "countingsafe" }
func (c counting) Get(context.Context, provider.Ref) (*provider.Secret, error) {
	fetches.Add(1)
	return &provider.Secret{Fields: map[string]string{"password": "pw"}, Release: provider.NopRelease}, nil
}

var registerOnce sync.Once

// duringLoad, when set, runs once in the middle of the next load: the config file has been read, the connector
// files have not, and the new configuration is not in place yet.
var duringLoad atomic.Pointer[func()]

func setup(t *testing.T, yaml string) (*app.App, string) {
	t.Helper()
	registerOnce.Do(func() {
		provider.Register("countingsafe", func(name string, _ map[string]any) (provider.Provider, error) {
			if f := duringLoad.Swap(nil); f != nil {
				(*f)()
			}
			return counting{name}, nil
		})
	})
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(path, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	al, _ := audit.Open("")
	a := &app.App{Path: path, Audit: al}
	if err := a.Load(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(a.Close)
	return a, path
}

func read(t *testing.T, a *app.App) {
	t.Helper()
	if _, err := a.State().Broker.Get(context.Background(), "s", provider.Ref{"k": "v"}); err != nil {
		t.Fatal(err)
	}
}

const base = "providers:\n  - {name: s, type: countingsafe, cache_ttl: 1m, token: x}\ncallers: []\n"

func TestReloadKeepsTheCacheForUnchangedSafes(t *testing.T) {
	fetches.Store(0)
	a, path := setup(t, base)
	read(t, a)
	read(t, a)
	if fetches.Load() != 1 {
		t.Fatalf("setup: expected one fetch, got %d", fetches.Load())
	}

	// A change that does not touch the Safe (a new caller), as the console does on every save.
	other := "providers:\n  - {name: s, type: countingsafe, cache_ttl: 1m, token: x}\ncallers: [{name: app, cidrs: [10.0.0.0/8]}]\n"
	if err := os.WriteFile(path, []byte(other), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := a.Load(); err != nil {
		t.Fatal(err)
	}
	read(t, a)
	if fetches.Load() != 1 {
		t.Fatalf("saving an unrelated change must not discard the warm cache (fetches=%d)", fetches.Load())
	}

	// Changing only the cache TTL does not change what a cached value is, so it is kept too.
	if err := os.WriteFile(path, []byte("providers:\n  - {name: s, type: countingsafe, cache_ttl: 2m, token: x}\ncallers: []\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := a.Load(); err != nil {
		t.Fatal(err)
	}
	read(t, a)
	if fetches.Load() != 1 {
		t.Fatalf("a cache-setting change must keep the cached value (fetches=%d)", fetches.Load())
	}
}

func TestReloadDropsTheCacheWhenTheSafeChanges(t *testing.T) {
	fetches.Store(0)
	a, path := setup(t, base)
	read(t, a)
	// The connection details changed (a different token reference): the old value cannot be trusted.
	if err := os.WriteFile(path, []byte("providers:\n  - {name: s, type: countingsafe, cache_ttl: 1m, token: y}\ncallers: []\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := a.Load(); err != nil {
		t.Fatal(err)
	}
	read(t, a)
	if fetches.Load() != 2 {
		t.Fatalf("a changed Safe must start with a cold cache, fetches=%d", fetches.Load())
	}
}

func TestAnInvalidCacheSettingKeepsTheRunningConfiguration(t *testing.T) {
	fetches.Store(0)
	a, path := setup(t, base)
	read(t, a)
	if err := os.WriteFile(path, []byte("providers:\n  - {name: s, type: countingsafe, cache_ttl: 99h, token: x}\ncallers: []\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := a.Load(); err == nil {
		t.Fatal("a 99h cache must be refused")
	}
	read(t, a)
	if fetches.Load() != 1 {
		t.Fatal("a rejected reload must leave the running configuration and its cache untouched")
	}
}

// ---------- config watcher ----------

func waitUntil(t *testing.T, what string, cond func() bool) {
	t.Helper()
	for i := 0; i < 300; i++ {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

func watch(t *testing.T, a *app.App) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	a.WatchConfig(ctx, 20*time.Millisecond)
}

func loads(result string) int64 {
	return metrics.Default.Value("ccgateway_config_loads_total", "result", result)
}

func TestWatcherReloadsWhenTheConfigFileChanges(t *testing.T) {
	a, path := setup(t, base)
	watch(t, a)
	before := a.State()
	changed := "providers:\n  - {name: s, type: countingsafe, cache_ttl: 1m, token: x}\ncallers: [{name: app, cidrs: [10.0.0.0/8]}]\n"
	if err := os.WriteFile(path, []byte(changed), 0o600); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, "the watcher to reload", func() bool { return a.State() != before && len(a.State().Cfg.Callers) == 1 })
}

func TestWatcherReportsABadConfigOnceAndKeepsRunning(t *testing.T) {
	a, path := setup(t, base)
	watch(t, a)
	running := a.State()
	errsBefore := loads("error")
	if err := os.WriteFile(path, []byte("providers:\n  - {name: s, type: countingsafe, cache_ttl: 99h, token: x}\ncallers: []\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, "the bad config to be rejected", func() bool { return loads("error") > errsBefore })
	time.Sleep(300 * time.Millisecond) // ~15 more ticks: it must not retry or re-report the same bad file
	if got := loads("error") - errsBefore; got != 1 {
		t.Fatalf("a rejected config must be reported once, not on every check: %d attempts", got)
	}
	if a.State() != running {
		t.Fatal("a rejected config must leave the running configuration untouched")
	}
	// The next real change is picked up again.
	good := "providers:\n  - {name: s, type: countingsafe, cache_ttl: 1m, token: x}\ncallers: [{name: later, cidrs: [10.0.0.0/8]}]\n"
	if err := os.WriteFile(path, []byte(good), 0o600); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, "the fixed config to load", func() bool { return a.State() != running && len(a.State().Cfg.Callers) == 1 })
}

func TestWatcherDoesNotRepeatAReloadSomethingElseAlreadyDid(t *testing.T) {
	a, path := setup(t, base)
	changed := "providers:\n  - {name: s, type: countingsafe, cache_ttl: 1m, token: x}\ncallers: [{name: app, cidrs: [10.0.0.0/8]}]\n"
	if err := os.WriteFile(path, []byte(changed), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := a.Load(); err != nil { // what the console does when it saves
		t.Fatal(err)
	}
	okAfter := loads("ok")
	st := a.State()
	watch(t, a)
	time.Sleep(300 * time.Millisecond)
	if loads("ok") != okAfter || a.State() != st {
		t.Fatalf("the watcher reloaded a change that had already been applied (loads %d -> %d)", okAfter, loads("ok"))
	}
}

func TestWatcherNoticesConnectorFileChanges(t *testing.T) {
	connDir := t.TempDir()
	cfg := "connectors_dir: " + filepath.ToSlash(connDir) + "\nproviders:\n  - {name: s, type: countingsafe, token: x}\ncallers: [{name: app, cidrs: [10.0.0.0/8]}]\n"
	a, _ := setup(t, cfg)
	watch(t, a)
	if len(a.State().Conns.All()) != 0 {
		t.Fatal("setup should start with no connectors")
	}
	conn := "name: c\nmatch: {host: api.example.com}\nprovider: s\ninject: {type: bearer}\ncallers: [app]\n"
	if err := os.WriteFile(filepath.Join(connDir, "c.yaml"), []byte(conn), 0o600); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, "the new connector to load", func() bool { return len(a.State().Conns.All()) == 1 })
}

const agentCfg = `providers:
  - {name: s, type: countingsafe, cache_ttl: 1m, token: x}
callers:
  - {name: agent, cidrs: [10.0.0.0/8]%s}
  - {name: other, cidrs: [10.0.0.0/8]}
ccp_accounts:
  - {safe: Prod, object: db, provider: s, ref: {k: v}, callers: [agent]}
`

func TestRevokeCallerTakesBackWhatItMayHaveBeenHanded(t *testing.T) {
	fetches.Store(0)
	a, _ := setup(t, fmtAgent(""))
	read(t, a)
	read(t, a)
	if fetches.Load() != 1 {
		t.Fatalf("setup: %d fetches", fetches.Load())
	}
	if n := a.RevokeCaller("agent", "test"); n != 1 {
		t.Fatalf("one secret was cached for this caller, revoked %d", n)
	}
	read(t, a)
	if fetches.Load() != 2 {
		t.Fatalf("a revoked secret is fetched afresh: %d", fetches.Load())
	}
	read(t, a)
	if n := a.RevokeCaller("other", "test"); n != 0 {
		t.Fatalf("a caller with no secrets revokes nothing, got %d", n)
	}
	read(t, a)
	if fetches.Load() != 2 {
		t.Fatalf("revoking an unrelated caller must leave the cache alone: %d", fetches.Load())
	}
}

func fmtAgent(extra string) string { return strings.Replace(agentCfg, "%s", extra, 1) }

func TestDisablingACallerByReloadRevokesItsSecrets(t *testing.T) {
	fetches.Store(0)
	a, path := setup(t, fmtAgent(""))
	read(t, a)
	if err := os.WriteFile(path, []byte(fmtAgent(", disabled: true")), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := a.Load(); err != nil {
		t.Fatal(err)
	}
	read(t, a)
	if fetches.Load() != 2 {
		t.Fatalf("disabling a caller must drop what it could have been handed (fetches=%d)", fetches.Load())
	}
	// reloading with the caller still disabled is not a new disabling
	if err := a.Load(); err != nil {
		t.Fatal(err)
	}
	read(t, a)
	if fetches.Load() != 2 {
		t.Fatalf("an unchanged disabled caller must not revoke again (fetches=%d)", fetches.Load())
	}
}

func TestExpiryRevokesOnceWhenTheWindowEnds(t *testing.T) {
	fetches.Store(0)
	a, _ := setup(t, fmtAgent(`, expires: "2026-12-01T00:00:00Z"`))
	read(t, a)
	a.SweepExpired(time.Date(2026, 11, 30, 0, 0, 0, 0, time.UTC)) // before the end
	read(t, a)
	if fetches.Load() != 1 {
		t.Fatalf("nothing is revoked before the window ends (fetches=%d)", fetches.Load())
	}
	now := time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC)
	a.SweepExpired(now)
	read(t, a)
	if fetches.Load() != 2 {
		t.Fatalf("the end of the window must take back the secrets (fetches=%d)", fetches.Load())
	}
	a.SweepExpired(now.Add(time.Hour))
	read(t, a)
	if fetches.Load() != 2 {
		t.Fatalf("an expiry is handled once (fetches=%d)", fetches.Load())
	}
}

func TestWarmReadsMarkedAccountsIntoTheCacheAtLoad(t *testing.T) {
	fetches.Store(0)
	cfg := "providers:\n  - {name: s, type: countingsafe, cache_ttl: 1m, token: x}\ncallers: [{name: app, cidrs: [10.0.0.0/8]}]\n" +
		"ccp_accounts:\n  - {safe: S, object: warm-me, provider: s, ref: {k: v}, callers: [app], cache: {warm: true}}\n" +
		"  - {safe: S, object: leave-me, provider: s, ref: {k: other}, callers: [app]}\n"
	a, _ := setup(t, cfg)
	deadline := time.Now().Add(3 * time.Second)
	for fetches.Load() < 1 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	time.Sleep(100 * time.Millisecond) // a second, unmarked read would show up here
	if fetches.Load() != 1 {
		t.Fatalf("only the marked account should be read ahead, fetches=%d", fetches.Load())
	}
	// the first real request is now a cache hit
	if _, err := a.State().Broker.Get(context.Background(), "s", provider.Ref{"k": "v"}); err != nil {
		t.Fatal(err)
	}
	if fetches.Load() != 1 {
		t.Fatalf("the warmed value should serve the request, fetches=%d", fetches.Load())
	}
}

func TestWarmWithoutATTLIsRefusedAtLoad(t *testing.T) {
	cfg := "providers:\n  - {name: s, type: countingsafe, token: x}\ncallers: [{name: app, cidrs: [10.0.0.0/8]}]\n" +
		"ccp_accounts:\n  - {safe: S, object: o, provider: s, ref: {k: v}, callers: [app], cache: {warm: true}}\n"
	dir := t.TempDir()
	p := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(p, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	al, _ := audit.Open("")
	a := &app.App{Path: p, Audit: al}
	provider.Register("countingsafe", func(name string, _ map[string]any) (provider.Provider, error) {
		if f := duringLoad.Swap(nil); f != nil {
			(*f)()
		}
		return counting{name}, nil
	})
	err := a.Load()
	if err == nil || !strings.Contains(err.Error(), "warm") {
		t.Fatalf("warm without a ttl is a mistake that must stop the load, got %v", err)
	}
}

// A file that changes while a load is under way must be loaded by the next check. If the load recorded the changed
// file as the one it had loaded, the old configuration would stay in force until somebody edited it again: a caller
// disabled at that moment would keep its access.
func TestWatcherAppliesAConfigThatChangedDuringALoad(t *testing.T) {
	a, path := setup(t, base)
	later := "providers:\n  - {name: s, type: countingsafe, cache_ttl: 1m, token: x}\ncallers: [{name: later, cidrs: [10.0.0.0/8]}]\n"
	change := func() {
		if err := os.WriteFile(path, []byte(later), 0o600); err != nil {
			t.Error(err)
		}
	}
	duringLoad.Store(&change)
	if err := a.Load(); err != nil {
		t.Fatal(err)
	}
	if len(a.State().Cfg.Callers) != 0 {
		t.Fatal("setup: the change must land after the config file was read")
	}
	watch(t, a)
	waitUntil(t, "the change made during the load", func() bool { return len(a.State().Cfg.Callers) == 1 })
}

// The same when two loads overlap (the console saves while the watcher reloads) and the older one finishes last.
func TestWatcherRecoversWhenAnOlderLoadFinishesLast(t *testing.T) {
	a, path := setup(t, base)
	later := "providers:\n  - {name: s, type: countingsafe, cache_ttl: 1m, token: x}\ncallers: [{name: later, cidrs: [10.0.0.0/8]}]\n"
	overlap := func() {
		if err := os.WriteFile(path, []byte(later), 0o600); err != nil {
			t.Error(err)
		}
		if err := a.Load(); err != nil {
			t.Error(err)
		}
	}
	duringLoad.Store(&overlap)
	if err := a.Load(); err != nil {
		t.Fatal(err)
	}
	if len(a.State().Cfg.Callers) != 0 {
		t.Fatal("setup: the older load must finish last")
	}
	watch(t, a)
	waitUntil(t, "the newer config to be restored", func() bool { return len(a.State().Cfg.Callers) == 1 })
}

// Starting the watcher must not reload a configuration that has not changed, connector files included.
func TestWatcherDoesNotReloadAnUnchangedConfigWithConnectors(t *testing.T) {
	dir := t.TempDir()
	conn := filepath.Join(dir, "c.yaml")
	if err := os.WriteFile(conn, []byte("name: c\nmatch: {host: c.example.com}\nprovider: s\nref: {k: v}\ninject: {type: bearer}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	a, _ := setup(t, "connectors_dir: '"+dir+"'\n"+base)
	st := a.State()
	watch(t, a)
	time.Sleep(300 * time.Millisecond)
	if a.State() != st {
		t.Fatal("the watcher reloaded an unchanged configuration")
	}
	if err := os.WriteFile(conn, []byte("name: c\nmatch: {host: d.example.com}\nprovider: s\nref: {k: v}\ninject: {type: bearer}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, "the connector change", func() bool { return a.State() != st })
}
