package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/Weaverlab-xyz/Credential-Gateway/internal/initcmd"
)

// initCommand scaffolds a ready-to-run folder and prints exactly what to do next.
func initCommand(args []string) {
	fs := flag.NewFlagSet("init", flag.ExitOnError)
	dir := fs.String("dir", "ccgateway-config", "folder to create")
	admin := fs.Int("admin-port", 9443, "web console port")
	ccp := fs.Int("ccp-port", 8443, "CCP endpoint port (0 disables)")
	proxy := fs.Int("proxy-port", 3128, "injecting proxy port (0 disables)")
	host := fs.String("listen", "127.0.0.1", "address to bind (use 0.0.0.0 only behind a firewall)")
	names := fs.String("hostnames", "", "extra DNS names / IPs for the TLS certificate, comma-separated")
	force := fs.Bool("force", false, "overwrite an existing config.yaml")
	_ = fs.Parse(args)

	var extra []string
	for _, n := range strings.Split(*names, ",") {
		if n = strings.TrimSpace(n); n != "" {
			extra = append(extra, n)
		}
	}
	r, err := initcmd.Run(initcmd.Options{Dir: *dir, AdminPort: *admin, CCPPort: *ccp, ProxyPort: *proxy, ListenHost: *host, Hostnames: extra, Force: *force})
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}

	// Reuse the command the user typed, so the printed line works as written.
	exe, show := os.Args[0], "cat"
	if runtime.GOOS == "windows" {
		show = "Get-Content"
		if !strings.ContainsAny(exe, `\/`) {
			exe = `.\` + exe
		}
	} else if !strings.Contains(exe, "/") {
		exe = "./" + exe
	}
	fmt.Printf("Created %s\n", r.Dir)
	fmt.Printf("  config.yaml   settings (the console edits safes, connectors and callers for you)\n")
	fmt.Printf("  admin.token   your console password; keep it private\n")
	if len(r.CertNames) > 0 {
		fmt.Printf("  certs/        a self-signed TLS certificate for %s\n", strings.Join(r.CertNames, ", "))
	} else {
		fmt.Printf("  certs/        (kept your existing certificate)\n")
	}
	fmt.Printf("  connectors/   one YAML file per application you connect (managed by the console)\n\n")
	fmt.Println("Next:")
	fmt.Printf("  1. Start the gateway:       %s -config \"%s\"\n", exe, filepath.Join(r.Dir, "config.yaml"))
	fmt.Printf("  2. Open the console:        %s   (your browser will warn about the self-signed certificate)\n", r.AdminURL)
	fmt.Printf("  3. Sign in with the token:  %s \"%s\"\n", show, r.TokenFile)
	fmt.Println("  4. Follow the \"Get started\" checklist in the console.")
	fmt.Println("\nFor production, install it as a service (docs/deployment.md) and use a certificate from your own CA.")
}
