//go:build unix

package main

import (
	"log"
	"os"
	"sort"
	"strings"

	"github.com/Weaverlab-xyz/Credential-Gateway/internal/config"
)

// secretFiles lists every configured file that holds a secret, with a label.
func secretFiles(cfg *config.Config) map[string]string {
	files := map[string]string{}
	add := func(path, what string) {
		if path != "" {
			files[path] = what
		}
	}
	add(cfg.Admin.TokenFile, "admin token")
	add(cfg.Admin.KeyFile, "admin TLS private key")
	add(cfg.CCP.KeyFile, "CCP TLS private key")
	add(cfg.Proxy.MITM.CAKey, "proxy CA private key")
	for _, p := range cfg.Providers {
		for k, v := range p.Options {
			if s, ok := v.(string); ok && strings.HasSuffix(k, "_file") && k != "ca_file" {
				add(s, "provider "+p.Name+" "+k)
			}
		}
	}
	return files
}

// warnInsecureFiles logs a warning for any secret-bearing file that other users
// on the machine can read. It never blocks startup: the operator decides.
func warnInsecureFiles(cfg *config.Config) {
	files := secretFiles(cfg)
	paths := make([]string, 0, len(files))
	for p := range files {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	for _, p := range paths {
		fi, err := os.Stat(p)
		if err != nil {
			continue // a missing file is reported where it is used
		}
		if mode := fi.Mode().Perm(); mode&0o077 != 0 {
			log.Printf("WARNING: %s (%s) is accessible to other users (mode %04o); run: chmod 600 %s", p, files[p], mode, p)
		}
	}
}
