package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/Weaverlab-xyz/Credential-Gateway/internal/admin"
	"github.com/Weaverlab-xyz/Credential-Gateway/internal/app"
	"github.com/Weaverlab-xyz/Credential-Gateway/internal/audit"
	"github.com/Weaverlab-xyz/Credential-Gateway/internal/config"
)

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
	warnInsecureFiles(cfg)
	al, err := audit.Open(cfg.AuditFile)
	if err != nil {
		return err
	}
	defer func() { _ = al.Close() }()

	a := &app.App{Path: cfgPath, Audit: al}
	if err := a.Load(); err != nil {
		return err
	}
	defer a.Close()
	st := a.State()
	al.Log(audit.Event{Kind: "startup", Outcome: "ok", Detail: fmt.Sprintf("providers=%d connectors=%d", len(cfg.Providers), len(st.Conns.All()))})
	defer al.Log(audit.Event{Kind: "shutdown", Outcome: "ok"})

	var servers []*http.Server
	errc := make(chan error, 3)

	if cfg.CCP.Listen != "" {
		s := &http.Server{Addr: cfg.CCP.Listen, Handler: a.CCPHandler(), ReadHeaderTimeout: 10 * time.Second}
		servers = append(servers, s)
		go func() {
			if cfg.CCP.Insecure {
				log.Printf("WARNING: CCP endpoint on plain HTTP %s (lab use only)", s.Addr)
				errc <- s.ListenAndServe()
				return
			}
			tc := &tls.Config{MinVersion: tls.VersionTLS12}
			if cfg.CCP.ClientCA != "" {
				pem, err := os.ReadFile(cfg.CCP.ClientCA)
				if err != nil {
					errc <- err
					return
				}
				pool := x509.NewCertPool()
				pool.AppendCertsFromPEM(pem)
				tc.ClientCAs, tc.ClientAuth = pool, tls.VerifyClientCertIfGiven
			}
			s.TLSConfig = tc
			log.Printf("CCP endpoint listening on https://%s", s.Addr)
			errc <- s.ListenAndServeTLS(cfg.CCP.CertFile, cfg.CCP.KeyFile)
		}()
	}
	if cfg.Proxy.Listen != "" {
		s := &http.Server{Addr: cfg.Proxy.Listen, Handler: a.ProxyHandler(), ReadHeaderTimeout: 10 * time.Second}
		servers = append(servers, s)
		go func() { log.Printf("injecting proxy listening on %s", s.Addr); errc <- s.ListenAndServe() }()
	}
	if cfg.Admin.Listen != "" {
		ad := &admin.Server{App: a}
		s := &http.Server{Addr: cfg.Admin.Listen, Handler: ad.Routes(), ReadHeaderTimeout: 10 * time.Second}
		servers = append(servers, s)
		go func() {
			if cfg.Admin.Insecure {
				log.Printf("WARNING: admin console on plain HTTP %s (lab use only)", s.Addr)
				errc <- s.ListenAndServe()
				return
			}
			log.Printf("admin console listening on https://%s", s.Addr)
			errc <- s.ListenAndServeTLS(cfg.Admin.CertFile, cfg.Admin.KeyFile)
		}()
	}
	if len(servers) == 0 {
		return fmt.Errorf("nothing to run: set ccp.listen, proxy.listen and/or admin.listen")
	}
	watchReload(ctx, a) // SIGHUP reloads the config on Linux/macOS

	var runErr error
	select {
	case err := <-errc:
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			runErr = err
		}
	case <-ctx.Done():
	}
	shutdown, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	for _, s := range servers {
		_ = s.Shutdown(shutdown)
	}
	return runErr
}
