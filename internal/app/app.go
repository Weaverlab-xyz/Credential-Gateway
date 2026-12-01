// Package app owns the running gateway state and swaps it atomically on
// reload, so the admin console can apply changes without a restart.
package app

import (
	"fmt"
	"net/http"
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
		br.Add(p, pc.TTL())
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
	return &State{
		Cfg: cfg, Broker: br, Conns: conns,
		CCP:   (&ccp.Handler{Cfg: cfg, Broker: br, Audit: al}).Routes(),
		Proxy: &proxy.Handler{Cfg: cfg, Connectors: conns, Broker: br, Audit: al, CA: ca},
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
