package app

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/Weaverlab-xyz/Credential-Gateway/internal/audit"
)

// fingerprint hashes the config file and every connector file, so a change to either is
// noticed. It fails (and the caller skips the tick) if the file is momentarily unreadable,
// as happens while Kubernetes swaps a ConfigMap volume in place.
func (a *App) fingerprint() (string, error) {
	h := sha256.New()
	b, err := os.ReadFile(a.Path)
	if err != nil {
		return "", err
	}
	h.Write(b)
	if st := a.State(); st != nil && st.Cfg.Connectors != "" {
		ents, err := os.ReadDir(st.Cfg.Connectors)
		if err == nil {
			sort.Slice(ents, func(i, j int) bool { return ents[i].Name() < ents[j].Name() })
			for _, e := range ents {
				ext := strings.ToLower(filepath.Ext(e.Name()))
				if e.IsDir() || (ext != ".yaml" && ext != ".yml") {
					continue
				}
				c, err := os.ReadFile(filepath.Join(st.Cfg.Connectors, e.Name()))
				if err != nil {
					return "", err
				}
				h.Write([]byte(e.Name()))
				h.Write(c)
			}
		}
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// WatchConfig reloads the configuration whenever the config file or a connector file
// changes, checking every interval. A configuration that fails validation is reported once
// and the running one keeps serving; the next real change is tried again. A reload made
// by something else (the console, SIGHUP) is recognised, so it is not repeated.
func (a *App) WatchConfig(ctx context.Context, every time.Duration) {
	go func() {
		t := time.NewTicker(every)
		defer t.Stop()
		rejected := ""
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
			}
			fp, err := a.fingerprint()
			if err != nil {
				continue
			}
			if last, _ := a.lastFP.Load().(string); fp == last || fp == rejected {
				continue
			}
			if err := a.Load(); err != nil {
				rejected = fp
				log.Printf("ERROR: the configuration changed on disk but was rejected, still running the previous one: %v", err)
				a.Audit.Log(audit.Event{Kind: "reload", Outcome: "error", Detail: "config changed on disk: rejected, previous configuration kept"})
				continue
			}
			rejected = ""
			log.Printf("configuration reloaded (the file changed)")
			a.Audit.Log(audit.Event{Kind: "reload", Outcome: "ok", Detail: "config changed on disk"})
		}
	}()
}
