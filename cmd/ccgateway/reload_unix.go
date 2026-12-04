//go:build unix

package main

import (
	"context"
	"log"
	"os"
	"os/signal"
	"syscall"

	"github.com/Weaverlab-xyz/Credential-Gateway/internal/app"
	"github.com/Weaverlab-xyz/Credential-Gateway/internal/audit"
)

// watchReload re-reads the config on SIGHUP (systemctl reload, kill -HUP). A bad
// config is rejected and the running configuration keeps serving. Listener
// addresses and certificates still need a restart.
func watchReload(ctx context.Context, a *app.App) {
	ch := make(chan os.Signal, 1)
	signal.Notify(ch, syscall.SIGHUP)
	go func() {
		defer signal.Stop(ch)
		for {
			select {
			case <-ctx.Done():
				return
			case <-ch:
				// SIGHUP also reopens the audit file, so a rotation tool that renames it and signals the gateway works.
				if err := a.Audit.Reopen(); err != nil {
					log.Printf("WARNING: could not reopen the audit log, still writing to the old file: %v", err)
				}
				if err := a.Load(); err != nil {
					log.Printf("reload failed, keeping the current configuration: %v", err)
					a.Audit.Log(audit.Event{Kind: "reload", Outcome: "error", Detail: "SIGHUP: config rejected, previous configuration kept"})
					continue
				}
				log.Printf("configuration reloaded")
				a.Audit.Log(audit.Event{Kind: "reload", Outcome: "ok", Detail: "SIGHUP"})
			}
		}
	}()
}
