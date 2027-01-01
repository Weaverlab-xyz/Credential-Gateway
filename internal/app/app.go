// Package app owns the running gateway state and swaps it atomically on
// reload, so the admin console can apply changes without a restart.
package app

import (
	"context"
	"fmt"
	"log"
	"math"
	"net/http"
	"reflect"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Weaverlab-xyz/Credential-Gateway/internal/approval"
	"github.com/Weaverlab-xyz/Credential-Gateway/internal/approval/servicenow"
	"github.com/Weaverlab-xyz/Credential-Gateway/internal/audit"
	"github.com/Weaverlab-xyz/Credential-Gateway/internal/broker"
	"github.com/Weaverlab-xyz/Credential-Gateway/internal/ccp"
	"github.com/Weaverlab-xyz/Credential-Gateway/internal/config"
	"github.com/Weaverlab-xyz/Credential-Gateway/internal/connector"
	"github.com/Weaverlab-xyz/Credential-Gateway/internal/identity"
	"github.com/Weaverlab-xyz/Credential-Gateway/internal/limits"
	"github.com/Weaverlab-xyz/Credential-Gateway/internal/metrics"
	"github.com/Weaverlab-xyz/Credential-Gateway/internal/mitm"
	"github.com/Weaverlab-xyz/Credential-Gateway/internal/provider"
	"github.com/Weaverlab-xyz/Credential-Gateway/internal/proxy"
	"github.com/Weaverlab-xyz/Credential-Gateway/internal/safelimit"
	"github.com/Weaverlab-xyz/Credential-Gateway/internal/version"
)

type State struct {
	// Limiters protects each Safe from the gateway (rate budget and 429 cooldown), by Safe name.
	Limiters map[string]*safelimit.Provider
	Cfg      *config.Config
	Broker   *broker.Broker
	Conns    *connector.Set
	CCP      http.Handler
	Proxy    http.Handler
	// Reverse serves the reverse-proxy listener (nil handler behaviour: refused) from the same proxy core.
	Reverse http.Handler
	// Warm lists the consumers that ask to be read into the cache in the background after a load.
	Warm []WarmTarget
	// fingerprint identifies the files this state was loaded from, so the file watcher can tell a change that has
	// not been applied yet from one that something else (the console, SIGHUP) did. It lives here so that the two
	// are always replaced together.
	fingerprint string
}

// WarmTarget is one secret to read ahead of the first request.
type WarmTarget struct {
	Name     string // for the log: the connector name or the CCP account
	Provider string
	Ref      provider.Ref
	Policy   broker.Policy
}

type App struct {
	Path  string
	Audit *audit.Logger
	state atomic.Pointer[State]
	// expired remembers which time-boxed callers were already revoked when their window ended.
	expired expiryTracker
}

// Build validates a config and constructs a full runtime without installing it.
func Build(cfg *config.Config, al *audit.Logger) (*State, error) {
	br := broker.New()
	approvers := map[string]approval.Approver{}
	for _, ac := range cfg.Approvers {
		sn, err := servicenow.New(ac)
		if err != nil {
			br.Close()
			return nil, err
		}
		approvers[ac.Name] = sn
	}
	limiters := map[string]*safelimit.Provider{}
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
		lim := wrapSafe(p, pc, cfg.FleetSize)
		limiters[pc.Name] = lim
		br.Add(lim, def)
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
		if c.Reverse.OAuth && cfg.Reverse.OAuth == nil {
			br.Close()
			return nil, fmt.Errorf("connector %s: reverse.oauth needs the reverse.oauth section (public_url and authorization_servers) in the gateway configuration", c.Name)
		}
		for _, n := range c.Callers {
			if cfg.CallerByName(n) == nil {
				br.Close()
				return nil, fmt.Errorf("connector %s: unknown caller %q", c.Name, n)
			}
		}
	}
	for _, c := range conns.All() {
		if c.Approval.Approver != "" && cfg.ApproverByName(c.Approval.Approver) == nil {
			br.Close()
			return nil, fmt.Errorf("connector %s: approval.approver %q is not in approvers", c.Name, c.Approval.Approver)
		}
		if c.Approval.Required && c.Approval.Approver == "" {
			if err := approvalsPossible(cfg, "connector "+c.Name); err != nil {
				br.Close()
				return nil, err
			}
		}
	}
	for _, a := range cfg.Accounts {
		if a.Approval.Required && a.Approval.Approver == "" {
			if err := approvalsPossible(cfg, "ccp account "+a.Safe+"/"+a.Object); err != nil {
				br.Close()
				return nil, err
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
		if !ca.NameConstrained() {
			log.Printf("WARNING: the proxy CA %s has no name constraints, so anyone who obtains its key can issue a certificate your clients trust for ANY host. Create one limited to the hosts you intercept with `ccgateway gen-ca -permit <domains>`.", m.CACert)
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
	var warm []WarmTarget
	for _, c := range conns.All() {
		if c.Cache.Warm {
			if connPol[c.Name].TTL <= 0 {
				br.Close()
				return nil, fmt.Errorf("connector %s: cache.warm needs a cache ttl (its own or the Safe's): there is nothing to keep warm without one", c.Name)
			}
			warm = append(warm, WarmTarget{Name: "connector " + c.Name, Provider: c.Provider, Ref: provider.Ref(c.Ref), Policy: connPol[c.Name]})
		}
	}
	acctPol := map[string]broker.Policy{}
	for _, a := range cfg.Accounts {
		pol, err := ResolvePolicy(br.Default(a.Provider), a.Cache)
		if err != nil {
			br.Close()
			return nil, fmt.Errorf("ccp account %s/%s: %w", a.Safe, a.Object, err)
		}
		acctPol[ccp.AccountKey(a.Safe, a.Object)] = pol
		if a.Cache.Warm {
			if pol.TTL <= 0 {
				br.Close()
				return nil, fmt.Errorf("ccp account %s/%s: cache.warm needs a cache ttl (its own or the Safe's): there is nothing to keep warm without one", a.Safe, a.Object)
			}
			warm = append(warm, WarmTarget{Name: "ccp account " + a.Safe + "/" + a.Object, Provider: a.Provider, Ref: provider.Ref(a.Ref), Policy: pol})
		}
	}
	ident := identity.NewMatcher(cfg, log.Printf)
	connLimits := ConnectorLimits(conns, cfg.FleetSize)
	ccpLimit := CCPLimit(cfg)
	px := &proxy.Handler{Cfg: cfg, Connectors: conns, Broker: br, Audit: al, CA: ca, Policies: connPol, Identity: ident, Limits: connLimits, Approvers: approvers}
	return &State{
		Limiters: limiters, Warm: warm,
		Cfg: cfg, Broker: br, Conns: conns,
		CCP:     (&ccp.Handler{Cfg: cfg, Broker: br, Audit: al, Policies: acctPol, Identity: ident, CallerLimit: ccpLimit, Approvers: approvers}).Routes(),
		Proxy:   px,
		Reverse: http.HandlerFunc(px.ServeReverse),
	}, nil
}

// approvalsPossible refuses a configuration that asks for approval when no one could give it: an
// approver acts in the console, and in read-only mode the console cannot approve.
func approvalsPossible(cfg *config.Config, who string) error {
	if cfg.Admin.Listen == "" || cfg.Admin.ReadOnly {
		return fmt.Errorf("%s: approval.required needs the web console (admin.listen) in writable mode, because that is where an approver acts; it is not available in read-only mode", who)
	}
	return nil
}

// ConnectorLimits builds the limiter of every connector that has limits, keyed by connector name.
func ConnectorLimits(conns *connector.Set, fleetSize int) map[string]*limits.Limiter {
	out := map[string]*limits.Limiter{}
	for _, c := range conns.All() {
		lc := limits.Config{RPS: c.Limits.RPS, Burst: c.Limits.Burst, CallerRPS: c.Limits.CallerRPS, CallerBurst: c.Limits.CallerBurst,
			ActorRPS: c.Limits.ActorRPS, ActorBurst: c.Limits.ActorBurst, MaxConcurrent: c.Limits.MaxConcurrent}
		if lc.Enabled() {
			out[c.Name] = limits.New(lc, fleetSize)
		}
	}
	return out
}

// CCPLimit builds the per-caller limiter of the CCP endpoint, or nil when none is configured.
func CCPLimit(cfg *config.Config) *limits.Limiter {
	if cfg.CCP.CallerRateLimitRPS <= 0 && cfg.CCP.ActorRateLimitRPS <= 0 {
		return nil
	}
	return limits.New(limits.Config{CallerRPS: cfg.CCP.CallerRateLimitRPS, CallerBurst: cfg.CCP.CallerRateLimitBurst,
		ActorRPS: cfg.CCP.ActorRateLimitRPS, ActorBurst: cfg.CCP.ActorRateLimitBurst}, cfg.FleetSize)
}

// Load reads the config file, builds, and installs the new state. On any error
// the previous state keeps running.
func (a *App) Load() error {
	err := a.load()
	result := "ok"
	if err != nil {
		result = "error"
	}
	metrics.Default.Inc("ccgateway_config_loads_total", "result", result)
	return err
}

func (a *App) load() error {
	// Each file is hashed before it is read for real. A change in between then leaves a fingerprint that does not
	// match the files, so the watcher loads again; hashing afterwards would mark the change as applied.
	configFP, fpErr := hashConfig(a.Path)
	cfg, err := config.Load(a.Path)
	if err != nil {
		return err
	}
	connectorsFP, connErr := hashConnectors(cfg.Connectors)
	st, err := Build(cfg, a.Audit)
	if err != nil {
		return err
	}
	if fpErr == nil && connErr == nil {
		st.fingerprint = configFP + connectorsFP
	}
	// Saving a change must not throw away warm caches (for Password Safe that would force new
	// check-outs): carry over entries for every Safe whose definition did not change.
	if old := a.state.Load(); old != nil {
		st.Broker.Adopt(old.Broker, func(safe string) bool { return sameSafe(old.Cfg, cfg, safe) })
	}
	old := a.state.Swap(st)
	if old != nil {
		old.Broker.Close()
		// A caller that has just been disabled loses what it was handed, not only its future access.
		for i := range cfg.Callers {
			c := &cfg.Callers[i]
			if !c.Disabled {
				continue
			}
			if was := old.Cfg.CallerByName(c.Name); was != nil && !was.Disabled {
				a.revokeIn(st, c.Name, "caller disabled")
			}
		}
	}
	if len(st.Warm) > 0 {
		go a.warm(st)
	}
	return nil
}

// warmWorkers is how many secrets are read ahead at once. The Safe's own rate budget still applies to each read.
const warmWorkers = 3

// warm reads each secret that asked for it into the cache. A failure is logged (never with a value) and is not
// fatal: the first request simply reads the Safe as it would have anyway. It stops if the state is replaced.
func (a *App) warm(st *State) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	var wg sync.WaitGroup
	var ok, failed atomic.Int32
	work := make(chan WarmTarget)
	for i := 0; i < warmWorkers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for t := range work {
				if _, err := st.Broker.GetWith(ctx, t.Provider, t.Ref, t.Policy); err != nil {
					failed.Add(1)
					log.Printf("cache warm: %s: %v", t.Name, err)
					continue
				}
				ok.Add(1)
			}
		}()
	}
	for _, t := range st.Warm {
		if a.state.Load() != st {
			break // superseded by a newer configuration
		}
		work <- t
	}
	close(work)
	wg.Wait()
	log.Printf("cache warm: %d read, %d failed", ok.Load(), failed.Load())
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

func (a *App) ReverseHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if h := a.State().Reverse; h != nil {
			h.ServeHTTP(w, r)
			return
		}
		http.NotFound(w, r)
	})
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
	if d, set, err := config.ParseCacheDuration(over.StaleIfError); err != nil {
		return pol, err
	} else if set {
		pol.StaleIfError = d
	}
	if d, set, err := config.ParseCacheDuration(over.NegativeTTL); err != nil {
		return pol, err
	} else if set {
		pol.NegativeTTL = d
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

// callWeights is how many API calls one read and one revalidation make against each kind of
// Safe. BeyondTrust counts calls, so the rate budget is spent in calls, not in reads.
// Password Safe: lookup + request + credential + check-in. Secrets Safe: a lookup plus the
// read (or download). Workload Credentials: one call.
var callWeights = map[string]struct{ get, revalidate int }{
	"passwordsafe":  {4, 1},
	"secretssafe":   {2, 1},
	"workloadcreds": {1, 1},
}

// wrapSafe puts the rate budget and the 429 cooldown around a Safe. The configured
// rate_limit_rps is the whole fleet's budget; this instance gets its share of it.
func wrapSafe(p provider.Provider, pc config.ProviderConfig, fleetSize int) *safelimit.Provider {
	fleet := max(fleetSize, 1)
	w, ok := callWeights[pc.Type]
	if !ok {
		w = struct{ get, revalidate int }{1, 1}
	}
	perInstance := pc.RateLimitRPS / float64(fleet)
	burst := pc.RateLimitBurst
	if burst == 0 {
		burst = int(math.Ceil(perInstance))
	}
	name := pc.Name
	return safelimit.Wrap(p, safelimit.Options{
		RPS: perInstance, Burst: burst, GetWeight: w.get, RevalidateWeight: w.revalidate,
		OnEvent: func(ev string) { metrics.Default.Inc("ccgateway_safe_limiter_events_total", "safe", name, "event", ev) },
	})
}

// RegisterMetrics exposes the gateway's counters and gauges on r. They read the current state
// at scrape time, so they stay correct across config reloads.
func (a *App) RegisterMetrics(r *metrics.Registry) {
	r.Describe("ccgateway_requests_total", "Requests handled by the proxy and CCP endpoint, by outcome, connector and caller name.")
	r.Describe("ccgateway_upstream_responses_total", "Responses from destinations, by connector and status class (2xx, 4xx, 5xx).")
	r.DescribeHistogram("ccgateway_request_duration_seconds", "Time to serve a request, from arrival to the last byte, by endpoint and connector.")
	r.DescribeGauge("ccgateway_inflight_requests", "Requests being served right now, by endpoint.")
	r.Describe("ccgateway_oauth_challenges_total", "OAuth sign-in challenges sent to reverse-proxy clients without a valid token, by connector and reason: no_token, invalid_token.")
	r.Describe("ccgateway_oauth_metadata_total", "OAuth protected-resource metadata documents served, by connector.")
	r.DescribeGauge("ccgateway_reverse_streams_active", "Reverse-proxy requests open right now, by connector.")
	r.Describe("ccgateway_credential_refresh_total", "Forced credential refreshes after a 401 (refresh_on_401), by connector and result: retried, unchanged, error.")
	r.Describe("ccgateway_reverse_streams_ended_total", "Reverse-proxy requests that ended, by connector and reason: completed, client_gone, idle, max_life, revoked.")
	r.Gauge("ccgateway_approvals", "Requests waiting for approval and approvals in force, by state.", func() []metrics.Sample {
		p, g := approval.Shared.Counts()
		return []metrics.Sample{{Labels: map[string]string{"state": "pending"}, Value: float64(p)}, {Labels: map[string]string{"state": "granted"}, Value: float64(g)}}
	})
	r.Describe("ccgateway_limited_total", "Requests refused by a gateway limit (not the Safe's), by endpoint, connector and reason: rate, caller_rate, concurrency, body_size.")
	r.Describe("ccgateway_config_loads_total", "Configuration loads, by result.")
	r.Describe("ccgateway_safe_limiter_events_total", "Rate-limit protection events per Safe: waited, throttled, upstream_429.")
	r.Gauge("ccgateway_build_info", "Build information.", func() []metrics.Sample {
		return []metrics.Sample{{Labels: map[string]string{"version": version.Version, "info": version.Info()}, Value: 1}}
	})
	r.CounterFunc("ccgateway_cache_events_total", "Cache outcomes: hit, miss, revalidated (confirmed unchanged), refetched, refreshed_ahead, error, served_stale (a cached value used past its ttl because the Safe was unavailable), served_not_found (a remembered not-found answered without asking the Safe).", func() []metrics.Sample {
		s := a.State().Broker.Stats()
		ev := func(name string, v int64) metrics.Sample {
			return metrics.Sample{Labels: map[string]string{"event": name}, Value: float64(v)}
		}
		return []metrics.Sample{ev("hit", s.Hits), ev("miss", s.Misses), ev("revalidated", s.Revalidated), ev("refetched", s.Refetched),
			ev("refreshed_ahead", s.Ahead), ev("error", s.Errors), ev("served_stale", s.Stale), ev("served_not_found", s.Negative)}
	})
	r.Gauge("ccgateway_cache_entries", "Values currently cached, by Safe.", func() []metrics.Sample {
		count := map[string]float64{}
		for _, e := range a.State().Broker.Stats().Entries {
			count[e.Safe]++
		}
		out := []metrics.Sample{}
		for _, p := range a.State().Cfg.Providers {
			out = append(out, metrics.Sample{Labels: map[string]string{"safe": p.Name}, Value: count[p.Name]})
		}
		return out
	})
	r.Gauge("ccgateway_safe_cooldown_seconds", "Seconds left on a Safe-imposed cooldown (after a 429); 0 when none.", func() []metrics.Sample {
		out := []metrics.Sample{}
		for name, l := range a.State().Limiters {
			out = append(out, metrics.Sample{Labels: map[string]string{"safe": name}, Value: l.Stats().Cooldown.Seconds()})
		}
		return out
	})
}
