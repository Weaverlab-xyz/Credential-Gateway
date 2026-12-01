package app_test

import (
	"context"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Weaverlab-xyz/Credential-Gateway/internal/app"
	"github.com/Weaverlab-xyz/Credential-Gateway/internal/audit"
	"github.com/Weaverlab-xyz/Credential-Gateway/internal/broker"
	"github.com/Weaverlab-xyz/Credential-Gateway/internal/config"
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

func setup(t *testing.T, yaml string) (*app.App, string) {
	t.Helper()
	registerOnce.Do(func() {
		provider.Register("countingsafe", func(name string, _ map[string]any) (provider.Provider, error) { return counting{name}, nil })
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
