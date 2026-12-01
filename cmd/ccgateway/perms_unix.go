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

// looseBits are the permission bits that make a secret file too open. On a normal host that is
// anything for group or others. In Kubernetes a mounted Secret is owned by root with the pod's
// fsGroup, and the kubelet makes it group-readable so a non-root process can read it; the group is
// the pod's own, so only world access counts there.
func looseBits(inKubernetes bool) os.FileMode {
	if inKubernetes {
		return 0o007
	}
	return 0o077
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
	bits := looseBits(os.Getenv("KUBERNETES_SERVICE_HOST") != "")
	for _, p := range paths {
		fi, err := os.Stat(p)
		if err != nil {
			continue // a missing file is reported where it is used
		}
		if mode := fi.Mode().Perm(); mode&bits != 0 {
			log.Printf("WARNING: %s (%s) is accessible to other users (mode %04o); run: chmod 600 %s", p, files[p], mode, p)
		}
	}
}
