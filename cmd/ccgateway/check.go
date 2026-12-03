package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/Weaverlab-xyz/Credential-Gateway/internal/app"
	"github.com/Weaverlab-xyz/Credential-Gateway/internal/audit"
	"github.com/Weaverlab-xyz/Credential-Gateway/internal/config"
	"github.com/Weaverlab-xyz/Credential-Gateway/internal/provider"
)

// checkCommand is `ccgateway check`: it says whether a configuration would start and whether each Safe
// can be reached, without starting the gateway and without reading any secret.
func checkCommand(args []string) {
	fs := flag.NewFlagSet("check", flag.ExitOnError)
	cfgPath := fs.String("config", "config.yaml", "path to config file")
	offline := fs.Bool("offline", false, "check the files only; do not contact any Safe")
	_ = fs.Parse(args) // ExitOnError: never returns an error
	abs, err := filepath.Abs(*cfgPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	os.Exit(runCheck(os.Stdout, abs, *offline))
}

// runCheck prints one line per check and returns the process exit code: 0 when everything passed.
func runCheck(w io.Writer, cfgPath string, offline bool) int {
	failed := 0
	ok := func(format string, a ...any) { fmt.Fprintf(w, "OK    "+format+"\n", a...) }
	bad := func(format string, a ...any) { failed++; fmt.Fprintf(w, "FAIL  "+format+"\n", a...) }

	cfg, err := config.Load(cfgPath)
	if err != nil {
		bad("configuration %s: %v", cfgPath, err)
		return 1
	}
	ok("configuration loads (%d Safes, %d callers, %d CCP accounts)", len(cfg.Providers), len(cfg.Callers), len(cfg.Accounts))

	al, err := audit.Open("") // a throwaway logger: checking must not write to the real audit file
	if err != nil {
		bad("audit logger: %v", err)
		return 1
	}
	st, err := app.Build(cfg, al)
	if err != nil {
		bad("connectors, callers and cache policies: %v", err)
		return 1
	}
	defer st.Broker.Close()
	ok("connectors, callers and cache policies are consistent (%d connectors)", len(st.Conns.All()))

	if offline {
		fmt.Fprintln(w, "skipped Safe connectivity (-offline)")
		return exitCode(failed)
	}
	for _, pc := range cfg.Providers {
		p, err := provider.New(pc.Type, pc.Name, pc.Options)
		if err != nil {
			bad("Safe %s: %v", pc.Name, err)
			continue
		}
		pg, can := p.(provider.Pinger)
		if !can {
			fmt.Fprintf(w, "SKIP  Safe %s (%s) cannot be tested without reading a secret\n", pc.Name, pc.Type)
			continue
		}
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		err = pg.Ping(ctx)
		cancel()
		if err != nil {
			bad("Safe %s (%s): %v", pc.Name, pc.Type, err)
			continue
		}
		ok("Safe %s (%s) is reachable and accepts the gateway's credentials", pc.Name, pc.Type)
	}
	return exitCode(failed)
}

func exitCode(failed int) int {
	if failed > 0 {
		return 1
	}
	return 0
}
