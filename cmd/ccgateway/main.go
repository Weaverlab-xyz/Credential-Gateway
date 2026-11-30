// ccgateway: safe-agnostic credential gateway (CCP-compatible API + injecting proxy).
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/Weaverlab-xyz/Credential-Gateway/internal/admin"
	"github.com/Weaverlab-xyz/Credential-Gateway/internal/app"
	"github.com/Weaverlab-xyz/Credential-Gateway/internal/audit"
	"github.com/Weaverlab-xyz/Credential-Gateway/internal/config"
	"github.com/Weaverlab-xyz/Credential-Gateway/internal/mitm"

	_ "github.com/Weaverlab-xyz/Credential-Gateway/internal/provider/passwordsafe"
	_ "github.com/Weaverlab-xyz/Credential-Gateway/internal/provider/secretssafe"
	_ "github.com/Weaverlab-xyz/Credential-Gateway/internal/provider/workloadcreds"
)

func genCA(args []string) {
	fs := flag.NewFlagSet("gen-ca", flag.ExitOnError)
	out := fs.String("out", "./certs", "directory for ca.crt and ca.key")
	permit := fs.String("permit", "", "comma-separated domains the CA may issue for (required), e.g. api.example.com,*.corp.example")
	days := fs.Int("days", 730, "CA lifetime in days")
	_ = fs.Parse(args) // ExitOnError: never returns an error
	var domains []string
	for _, d := range strings.Split(*permit, ",") {
		if d = strings.TrimSpace(d); d != "" {
			domains = append(domains, d)
		}
	}
	certPEM, keyPEM, err := mitm.Generate(domains, *days)
	if err != nil {
		log.Fatal(err)
	}
	cp, kp, err := mitm.WriteFiles(*out, certPEM, keyPEM)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("Created %s and %s\nDistribute ONLY %s to clients; protect %s like any CA key.\nThe CA can only ever issue for: %s\n", cp, kp, cp, kp, strings.Join(domains, ", "))
}

func main() {
	if len(os.Args) > 1 && os.Args[1] == "gen-ca" {
		genCA(os.Args[2:])
		return
	}
	cfgPath := flag.String("config", "config.yaml", "path to config file")
	verify := flag.String("verify-audit", "", "verify an audit log's hash chain and exit")
	flag.Parse()

	if *verify != "" {
		n, err := audit.Verify(*verify)
		if err != nil {
			log.Fatalf("audit chain INVALID after %d records: %v", n, err)
		}
		fmt.Printf("audit chain OK (%d records)\n", n)
		return
	}
	if err := run(*cfgPath); err != nil {
		log.Fatal(err)
	}
}

func run(cfgPath string) error {
	cfg, err := config.Load(cfgPath)
	if err != nil {
		return err
	}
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
		return fmt.Errorf("nothing to run: set ccp.listen and/or proxy.listen")
	}

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	select {
	case err := <-errc:
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			return err
		}
	case <-sig:
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	for _, s := range servers {
		_ = s.Shutdown(ctx)
	}
	return nil
}
