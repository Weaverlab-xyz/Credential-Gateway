package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sync/atomic"
	"time"

	"github.com/Weaverlab-xyz/Credential-Gateway/internal/admin"
	"github.com/Weaverlab-xyz/Credential-Gateway/internal/app"
	"github.com/Weaverlab-xyz/Credential-Gateway/internal/audit"
	"github.com/Weaverlab-xyz/Credential-Gateway/internal/auditsink"
	"github.com/Weaverlab-xyz/Credential-Gateway/internal/config"
	"github.com/Weaverlab-xyz/Credential-Gateway/internal/metrics"
	"github.com/Weaverlab-xyz/Credential-Gateway/internal/spiffe"
	"github.com/Weaverlab-xyz/Credential-Gateway/internal/tlsutil"
)

// listener is one bound port and how to serve it.
type listener struct {
	name  string
	ln    net.Listener
	srv   *http.Server
	serve func() error
}

// run starts every configured listener and blocks until ctx is cancelled (a
// signal, or the Windows service manager asking to stop) or a listener fails.
//
// Relative paths in the config (audit_file, certificates, token files,
// connectors_dir, ...) are resolved against the config file's directory, not the
// process working directory. This matters because services start in unrelated
// directories (System32 on Windows, / under systemd).
func run(ctx context.Context, cfgPath string) error {
	cfgPath, err := filepath.Abs(cfgPath)
	if err != nil {
		return err
	}
	if err := os.Chdir(filepath.Dir(cfgPath)); err != nil {
		return fmt.Errorf("cannot enter the config directory: %w", err)
	}
	cfg, err := config.Load(cfgPath)
	if err != nil {
		return err
	}
	setupLogging(cfg.LogFormat)
	if err := tlsutil.SetPolicy(cfg.TLS.KeyExchange); err != nil {
		return err
	}
	if p := tlsutil.Policy(); p != tlsutil.Default {
		log.Printf("TLS key exchange policy: %s", p)
	}
	warnInsecureFiles(cfg)
	al, err := audit.Open(cfg.AuditFile)
	if err != nil {
		return err
	}
	defer func() { _ = al.Close() }()
	al.OnEvent = recordRequest
	sinks, err := auditsink.Open(cfg.AuditSinks, log.Printf)
	if err != nil {
		return err
	}
	defer sinks.Close() // runs after the shutdown record below, so that one is delivered too
	if len(sinks) > 0 {
		al.SetSink(sinks.Send)
		log.Printf("forwarding the audit log to %d collector(s)", len(sinks))
	}

	a := &app.App{Path: cfgPath, Audit: al}
	if err := a.Load(); err != nil {
		return err
	}
	defer a.Close()
	a.RegisterMetrics(metrics.Default)
	st := a.State()
	al.Log(audit.Event{Kind: "startup", Outcome: "ok", Detail: fmt.Sprintf("providers=%d connectors=%d", len(cfg.Providers), len(st.Conns.All()))})
	defer al.Log(audit.Event{Kind: "shutdown", Outcome: "ok"})

	// ready is what /readyz reports: true once every listener is bound, false as soon as we are
	// asked to stop, so a load balancer or Kubernetes Service drains us before we close.
	var ready atomic.Bool
	metrics.Default.Gauge("ccgateway_ready", "1 when the gateway is ready for traffic.", func() []metrics.Sample {
		v := 0.0
		if ready.Load() && spiffe.Ready(servesSVID(cfg)) {
			v = 1
		}
		return []metrics.Sample{{Value: v}}
	})

	listeners, err := bindAll(cfg, a, &ready)
	if err != nil {
		return err
	}
	errc := make(chan error, len(listeners))
	for _, l := range listeners {
		go func() { errc <- l.serve() }()
	}
	if len(listeners) == 0 {
		return fmt.Errorf("nothing to run: set ccp.listen, proxy.listen, admin.listen and/or ops.listen")
	}
	watchReload(ctx, a) // SIGHUP reloads the config on Linux/macOS
	if d, set, _ := config.ParseCacheDuration(cfg.WatchConfig); set && d > 0 {
		a.WatchConfig(ctx, d) // picks up Kubernetes ConfigMap updates
		log.Printf("watching the configuration for changes every %s", d)
	}
	a.WatchExpiry(ctx, 15*time.Second) // takes back a time-boxed caller's secrets when its window ends
	ready.Store(true)

	var runErr error
	select {
	case err := <-errc:
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			runErr = err
		}
	case <-ctx.Done():
	}
	ready.Store(false)
	if d, set, _ := config.ParseCacheDuration(cfg.ShutdownDelay); set && d > 0 && runErr == nil {
		log.Printf("stopping: reporting not ready and draining for %s before closing listeners", d)
		time.Sleep(d)
	}
	shutdown, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	for _, l := range listeners { // the ops listener is last so probes keep answering while we drain
		_ = l.srv.Shutdown(shutdown)
	}
	return runErr
}

// servesSVID reports whether a listener presents the gateway's own SVID, so that it cannot serve without a current one.
func servesSVID(cfg *config.Config) bool { return cfg.CCP.TLSSpiffe || cfg.Reverse.TLSSpiffe }

// bindAll opens every configured port before serving anything, so a port conflict or bad
// address is a clear startup error rather than a failure in a background goroutine.
func bindAll(cfg *config.Config, a *app.App, ready *atomic.Bool) ([]listener, error) {
	var out []listener
	closeAll := func() {
		for _, l := range out {
			_ = l.ln.Close()
		}
	}
	add := func(name, addr string, h http.Handler, tlsCfg *tls.Config, cert, key string, proxyProto bool) error {
		raw, err := net.Listen("tcp", addr)
		if err != nil {
			closeAll()
			return fmt.Errorf("cannot start the %s on %s: %w", name, addr, err)
		}
		ln := raw
		if proxyProto {
			ln = proxyProtocolListener(raw, cfg.TrustedNets())
		}
		srv := &http.Server{Addr: addr, Handler: h, ReadHeaderTimeout: 10 * time.Second, TLSConfig: tlsCfg}
		l := listener{name: name, ln: ln, srv: srv}
		if tlsCfg != nil {
			l.serve = func() error { log.Printf("%s listening on https://%s", name, addr); return srv.ServeTLS(ln, cert, key) }
		} else {
			l.serve = func() error { log.Printf("%s listening on http://%s", name, addr); return srv.Serve(ln) }
		}
		out = append(out, l)
		return nil
	}

	if cfg.CCP.Listen != "" {
		var tc *tls.Config
		cert, key := cfg.CCP.CertFile, cfg.CCP.KeyFile
		if cfg.CCP.Insecure {
			log.Printf("WARNING: CCP endpoint on plain HTTP %s (lab use only)", cfg.CCP.Listen)
			cert, key = "", ""
		} else {
			tc = tlsutil.Apply(&tls.Config{MinVersion: tls.VersionTLS12})
			if cfg.CCP.TLSSpiffe {
				tc.GetCertificate = spiffe.ServerCertificate
			}
			if err := clientCerts(tc, cert, key, cfg.CCP.ClientCA, cfg.Spiffe.Configured()); err != nil {
				return nil, err
			}
		}
		if err := add("CCP endpoint", cfg.CCP.Listen, a.CCPHandler(), tc, cert, key, cfg.CCP.ProxyProtocol); err != nil {
			return nil, err
		}
	}
	if rc := cfg.Reverse; rc.Enabled() {
		var tc *tls.Config
		cert, key := rc.CertFile, rc.KeyFile
		if rc.Insecure {
			log.Printf("WARNING: reverse proxy on plain HTTP %s (lab use only, or behind a load balancer that ends TLS)", rc.Listen)
			cert, key = "", ""
		} else {
			tc = tlsutil.Apply(&tls.Config{MinVersion: tls.VersionTLS12})
			if rc.TLSSpiffe {
				tc.GetCertificate = spiffe.ServerCertificate
			}
			if err := clientCerts(tc, cert, key, rc.ClientCA, cfg.Spiffe.Configured()); err != nil {
				closeAll()
				return nil, err
			}
		}
		if err := add("reverse proxy", rc.Listen, a.ReverseHandler(), tc, cert, key, rc.ProxyProtocol); err != nil {
			closeAll()
			return nil, err
		}
	}
	if cfg.Proxy.Listen != "" {
		if err := add("injecting proxy", cfg.Proxy.Listen, a.ProxyHandler(), nil, "", "", cfg.Proxy.ProxyProtocol); err != nil {
			closeAll()
			return nil, err
		}
	}
	if cfg.Admin.Listen != "" {
		cert, key := cfg.Admin.CertFile, cfg.Admin.KeyFile
		var adminTLS *tls.Config
		if !cfg.Admin.Insecure {
			adminTLS = tlsutil.Apply(&tls.Config{MinVersion: tls.VersionTLS12})
		}
		if cfg.Admin.Insecure {
			log.Printf("WARNING: admin console on plain HTTP %s (lab use only)", cfg.Admin.Listen)
			cert, key = "", ""
		}
		if err := add("admin console", cfg.Admin.Listen, (&admin.Server{App: a}).Routes(), adminTLS, cert, key, false); err != nil {
			closeAll()
			return nil, err
		}
	}
	if cfg.Ops.Listen != "" {
		mux := http.NewServeMux()
		mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("ok")) })
		mux.HandleFunc("/readyz", func(w http.ResponseWriter, _ *http.Request) {
			// With a SPIFFE Workload API the gateway is not ready until its first SVID has arrived, and a tls_spiffe
			// listener needs one that has not expired.
			if ready.Load() && spiffe.Ready(servesSVID(cfg)) {
				_, _ = w.Write([]byte("ready"))
				return
			}
			http.Error(w, "not ready", http.StatusServiceUnavailable)
		})
		mux.Handle("/metrics", metrics.Default.Handler())
		if err := add("operations endpoint", cfg.Ops.Listen, mux, nil, "", "", false); err != nil {
			closeAll()
			return nil, err
		}
	}
	// ops (when present) was added last, so it is shut down last.
	return out, nil
}

// recordRequest turns audit events into request metrics. Labels are limited to bounded,
// configured names (a connector, a caller's configured name); a network address, certificate,
// token or secret is never a label.
func recordRequest(e audit.Event) {
	switch e.Kind {
	case "proxy":
		metrics.Default.Inc("ccgateway_requests_total", "kind", "proxy", "outcome", e.Outcome, "connector", e.Connector, "caller", e.Caller)
	case "ccp":
		metrics.Default.Inc("ccgateway_requests_total", "kind", "ccp", "outcome", e.Outcome, "caller", e.Caller)
	}
}

// clientCerts lets a TLS listener accept (but not require) client certificates: those chaining to client_ca
// and, when the spiffe section is configured, those chaining to the current bundle of a trusted SPIFFE trust
// domain. The bundles are read at each handshake, so a rotation needs no restart. This is the coarse gate; the
// identity layer then checks a certificate against the bundle of its own trust domain.
//
// cert and key are the listener's own certificate files, if it has them: with SPIFFE each connection gets its own
// copy of the settings, which replaces the one http.Server.ServeTLS adds the files and HTTP/2 to, so both must be
// in it already.
func clientCerts(tc *tls.Config, cert, key, clientCA string, withSpiffe bool) error {
	var pem []byte
	if clientCA != "" {
		var err error
		if pem, err = os.ReadFile(clientCA); err != nil {
			return err
		}
	}
	if !withSpiffe {
		if pem != nil {
			pool := x509.NewCertPool()
			pool.AppendCertsFromPEM(pem)
			tc.ClientCAs, tc.ClientAuth = pool, tls.VerifyClientCertIfGiven
		}
		return nil
	}
	if cert != "" {
		pair, err := tls.LoadX509KeyPair(cert, key)
		if err != nil {
			return fmt.Errorf("tls_cert and tls_key: %w", err)
		}
		tc.Certificates = []tls.Certificate{pair}
	}
	tc.ClientAuth = tls.VerifyClientCertIfGiven
	tc.NextProtos = []string{"h2", "http/1.1"}
	base := tc.Clone()
	tc.GetConfigForClient = func(*tls.ClientHelloInfo) (*tls.Config, error) {
		c := base.Clone()
		if a := spiffe.Current(); a != nil {
			c.ClientCAs = a.ClientCAs(pem)
		} else if pem != nil {
			c.ClientCAs = x509.NewCertPool()
			c.ClientCAs.AppendCertsFromPEM(pem)
		}
		return c, nil
	}
	return nil
}
