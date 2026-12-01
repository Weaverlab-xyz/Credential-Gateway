// Package app owns the running gateway state and swaps it atomically on
// reload, so the admin console can apply changes without a restart.
package app

import (
	"fmt"
	"net/http"
	"reflect"
	"sync/atomic"

	"github.com/Weaverlab-xyz/Credential-Gateway/internal/audit"
	"github.com/Weaverlab-xyz/Credential-Gateway/internal/broker"
	"github.com/Weaverlab-xyz/Credential-Gateway/internal/ccp"
	"github.com/Weaverlab-xyz/Credential-Gateway/internal/config"
	"github.com/Weaverlab-xyz/Credential-Gateway/internal/connector"
	"github.com/Weaverlab-xyz/Credential-Gateway/internal/mitm"
	"github.com/Weaverlab-xyz/Credential-Gateway/internal/provider"
	"github.com/Weaverlab-xyz/Credential-Gateway/internal/proxy"
)

type State struct {
	Cfg    *config.Config
	Broker *broker.Broker
	Conns  *connector.Set
	CCP    http.Handler
	Proxy  http.Handler
}

type App struct {
	Path  string
	Audit *audit.Logger
	state atomic.Pointer[State]
}

// Build validates a config and constructs a full runtime without installing it.
func Build(cfg *config.Config, al *audit.Logger) (*State, error) {
	br := broker.New()
	for _, pc := range cfg.Providers {
		p, err := provider.New(pc.Type, pc.Name, pc.Options)
		if err != nil {
			br.Close()
			return nil, fmt.Errorf("provider %s: %w", pc.Name, err)
		}
		def, err := ResolvePolicy(broker.Policy{Conditional: true}, pc.CachePolicy())
		if err != nil {
			br.Close()
			return nil, fmt.Errorf("safe %s: %w", pc.Name, err)
		}
		br.Add(p, def)
	}
	conns, err := connector.Load(cfg.Connectors)
	if err != nil {
		br.Close()
		return nil, err
	}
	for _, c := range conns.All() {
		if !br.Has(c.Provider) {
			br.Close()
			return nil, fmt.Errorf("connector %s: unknown provider %q", c.Name, c.Provider)
		}
		for _, n := range c.Callers {
			if cfg.CallerByName(n) == nil {
				br.Close()
				return nil, fmt.Errorf("connector %s: unknown caller %q", c.Name, n)
			}
		}
	}
	var ca *mitm.CA
	if m := cfg.Proxy.MITM; m.Enabled() {
		var err error
		if ca, err = mitm.Load(m.CACert, m.CAKey); err != nil {
			br.Close()
			return nil, err
		}
	}
	// Effective cache policy per consumer: the Safe default with the consumer's overrides on top.
	connPol := map[string]broker.Policy{}
	for _, c := range conns.All() {
		pol, err := ResolvePolicy(br.Default(c.Provider), c.Cache)
		if err != nil {
			br.Close()
			return nil, fmt.Errorf("connector %s: %w", c.Name, err)
		}
		connPol[c.Name] = pol
	}
	acctPol := map[string]broker.Policy{}
	for _, a := range cfg.Accounts {
		pol, err := ResolvePolicy(br.Default(a.Provider), a.Cache)
		if err != nil {
			br.Close()
			return nil, fmt.Errorf("ccp account %s/%s: %w", a.Safe, a.Object, err)
		}
		acctPol[ccp.AccountKey(a.Safe, a.Object)] = pol
	}
	return &State{
		Cfg: cfg, Broker: br, Conns: conns,
		CCP:   (&ccp.Handler{Cfg: cfg, Broker: br, Audit: al, Policies: acctPol}).Routes(),
		Proxy: &proxy.Handler{Cfg: cfg, Connectors: conns, Broker: br, Audit: al, CA: ca, Policies: connPol},
	}, nil
}

// Load reads the config file, builds, and installs the new state. On any error
// the previous state keeps running.
func (a *App) Load() error {
	cfg, err := config.Load(a.Path)
	if err != nil {
		return err
	}
	st, err := Build(cfg, a.Audit)
	if err != nil {
		return err
	}
	// Saving a change must not throw away warm caches (for Password Safe that would force new
	// check-outs): carry over entries for every Safe whose definition did not change.
	if old := a.state.Load(); old != nil {
		st.Broker.Adopt(old.Broker, func(safe string) bool { return sameSafe(old.Cfg, cfg, safe) })
	}
	if old := a.state.Swap(st); old != nil {
		old.Broker.Close()
	}
	return nil
}

func (a *App) State() *State { return a.state.Load() }

func (a *App) Close() {
	if s := a.state.Load(); s != nil {
		s.Broker.Close()
	}
}

// CCPHandler and ProxyHandler always dispatch to the current state.
func (a *App) CCPHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { a.State().CCP.ServeHTTP(w, r) })
}

func (a *App) ProxyHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { a.State().Proxy.ServeHTTP(w, r) })
}

// ResolvePolicy layers a consumer's overrides on a base policy. Anything the consumer does
// not set is inherited. A refresh-ahead window that would not fit inside the effective TTL
// is shortened to half of it, so inheriting a long window under a short TTL cannot make
// every hit trigger a refresh.
func ResolvePolicy(base broker.Policy, over config.CachePolicy) (broker.Policy, error) {
	pol := base
	if d, set, err := config.ParseCacheDuration(over.TTL); err != nil {
		return pol, err
	} else if set {
		pol.TTL = d
	}
	if d, set, err := config.ParseCacheDuration(over.RefreshAhead); err != nil {
		return pol, err
	} else if set {
		pol.RefreshAhead = d
	}
	if over.Conditional != nil {
		pol.Conditional = *over.Conditional
	}
	if pol.TTL > 0 && pol.RefreshAhead >= pol.TTL {
		pol.RefreshAhead = pol.TTL / 2
	}
	return pol, nil
}

// sameSafe reports whether a Safe's connection definition is identical in both configs
// (cache settings are deliberately ignored: they do not change what a cached value is).
func sameSafe(oldCfg, newCfg *config.Config, name string) bool {
	find := func(c *config.Config) *config.ProviderConfig {
		for i := range c.Providers {
			if c.Providers[i].Name == name {
				return &c.Providers[i]
			}
		}
		return nil
	}
	o, n := find(oldCfg), find(newCfg)
	return o != nil && n != nil && o.Type == n.Type && reflect.DeepEqual(o.Options, n.Options)
}
