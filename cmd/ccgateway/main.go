// ccgateway: safe-agnostic credential gateway (CCP-compatible API + injecting proxy).
//
// Usage:
//
//	ccgateway init                       create a ready-to-run config folder (start here)
//	ccgateway -config config.yaml        run the gateway
//	ccgateway service install|...        manage the Windows service (Windows only)
//	ccgateway check [-config f] [-offline]  say whether a config would start and each Safe is reachable
//	ccgateway migrate -in inventory.csv     turn a CyberArk CCP inventory into callers and CCP accounts
//	ccgateway gen-token                print a random token for a caller's token_env / token_file
//	ccgateway gen-ca -permit <domains>   create a name-constrained CA for HTTPS interception
//	ccgateway -verify-audit audit.jsonl  verify an audit log's hash chain
//	ccgateway version
package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/Weaverlab-xyz/Credential-Gateway/internal/audit"
	"github.com/Weaverlab-xyz/Credential-Gateway/internal/mitm"
	"github.com/Weaverlab-xyz/Credential-Gateway/internal/version"

	_ "github.com/Weaverlab-xyz/Credential-Gateway/internal/provider/passwordsafe"
	_ "github.com/Weaverlab-xyz/Credential-Gateway/internal/provider/secretssafe"
	_ "github.com/Weaverlab-xyz/Credential-Gateway/internal/provider/workloadcreds"
)

func genCA(args []string) {
	fs := flag.NewFlagSet("gen-ca", flag.ExitOnError)
	out := fs.String("out", "./certs", "directory for ca.crt and ca.key")
	permit := fs.String("permit", "", "comma-separated domains the CA may issue for (required), e.g. api.example.com,*.corp.example; list an IP address or CIDR (10.1.2.0/24) to allow hosts reached by address, otherwise none are")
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
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "gen-ca":
			genCA(os.Args[2:])
			return
		case "init":
			initCommand(os.Args[2:])
			return
		case "check":
			checkCommand(os.Args[2:])
			return
		case "migrate":
			migrateCommand(os.Args[2:])
			return
		case "gen-token":
			genToken()
			return
		case "service":
			serviceCommand(os.Args[2:])
			return
		case "version", "-version", "--version":
			fmt.Println("ccgateway", version.Info())
			return
		}
	}
	cfgPath := flag.String("config", "config.yaml", "path to config file")
	verify := flag.String("verify-audit", "", "verify an audit log's hash chain and exit")
	flag.Parse()

	if *verify != "" {
		n, err := audit.Verify(*verify)
		if err != nil {
			log.Fatalf("audit chain INVALID after %d records: %v", n, err)
		}
		if n == 0 {
			// An empty file proves nothing: it is also what is left if the log was deleted or emptied.
			log.Fatalf("audit chain NOT VERIFIED: %s holds no audit records", *verify)
		}
		fmt.Printf("audit chain OK (%d records)\n", n)
		return
	}
	abs, err := filepath.Abs(*cfgPath)
	if err != nil {
		log.Fatal(err)
	}
	if isWindowsService() {
		if err := runAsService(abs); err != nil {
			log.Fatal(err)
		}
		return
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, abs); err != nil {
		log.Fatal(err)
	}
}
