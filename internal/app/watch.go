package app

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"log"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Weaverlab-xyz/Credential-Gateway/internal/audit"
)

// fingerprint hashes the config file and every connector file, so a change to either is
// noticed. It fails (and the caller skips the tick) if the file is momentarily unreadable,
// as happens while Kubernetes swaps a ConfigMap volume in place.
func (a *App) fingerprint() (string, error) {
	c, err := hashConfig(a.Path)
	if err != nil {
		return "", err
	}
	dir := ""
	if st := a.State(); st != nil {
		dir = st.Cfg.Connectors
	}
	d, err := hashConnectors(dir)
	return c + d, err
}

func hashConfig(path string) (string, error) {
	b, err := os.ReadFile(path) //nolint:gosec // operator-supplied config path
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:]), nil
}

func hashConnectors(dir string) (string, error) {
	h := sha256.New()
	if dir != "" {
		ents, err := os.ReadDir(dir) // sorted by name
		if err == nil {
			for _, e := range ents {
				ext := strings.ToLower(filepath.Ext(e.Name()))
				if e.IsDir() || (ext != ".yaml" && ext != ".yml") {
					continue
				}
				c, err := os.ReadFile(filepath.Join(dir, e.Name()))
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
			if st := a.State(); (st != nil && fp == st.fingerprint) || fp == rejected {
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
