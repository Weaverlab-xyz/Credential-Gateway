package main

import (
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/Weaverlab-xyz/Credential-Gateway/internal/config"
	"github.com/Weaverlab-xyz/Credential-Gateway/internal/migrate"
)

// migrateCommand is `ccgateway migrate`: it turns an inventory of CyberArk CCP applications and accounts
// (a CSV file) into callers and CCP accounts for config.yaml, plus a report of what still needs a decision.
// It reads one file and writes two; it contacts nothing and reads no secret.
func migrateCommand(args []string) {
	fs := flag.NewFlagSet("migrate", flag.ExitOnError)
	in := fs.String("in", "", "the inventory CSV (see -template)")
	outDir := fs.String("out", ".", "folder to write migration-callers-accounts.yaml and migration-report.md to")
	cfgPath := fs.String("config", "", "your existing config.yaml: its Safes are checked against, and names already in use are avoided")
	template := fs.Bool("template", false, "print an example inventory file and exit")
	force := fs.Bool("force", false, "overwrite migration-callers-accounts.yaml and migration-report.md if they exist")
	_ = fs.Parse(args) // ExitOnError: never returns an error
	os.Exit(runMigrate(os.Stdout, os.Stderr, *in, *outDir, *cfgPath, *template, *force))
}

// runMigrate returns the exit code: 0 when everything mapped with nothing left to decide, 1 on an error,
// 2 when output was written but items need a decision.
func runMigrate(stdout, stderr io.Writer, in, outDir, cfgPath string, template, force bool) int {
	if template {
		fmt.Fprint(stdout, migrate.Template)
		return 0
	}
	if in == "" {
		fmt.Fprintln(stderr, "migrate: -in <inventory.csv> is required (`ccgateway migrate -template` prints an example)")
		return 1
	}
	f, err := os.Open(in)
	if err != nil {
		fmt.Fprintln(stderr, "migrate:", err)
		return 1
	}
	defer f.Close()
	rows, pf, err := migrate.Parse(f)
	if err != nil {
		fmt.Fprintln(stderr, "migrate:", err)
		return 1
	}
	var existing *config.Config
	if cfgPath != "" {
		existing, err = config.Load(cfgPath)
		if err != nil {
			fmt.Fprintln(stderr, "migrate: configuration:", err)
			return 1
		}
	}
	res := migrate.Build(rows, existing)
	res.Findings = append(pf, res.Findings...)
	frag, err := migrate.Fragment(res)
	if err != nil {
		fmt.Fprintln(stderr, "migrate:", err)
		return 1
	}
	if err := os.MkdirAll(outDir, 0o750); err != nil {
		fmt.Fprintln(stderr, "migrate:", err)
		return 1
	}
	fragPath := filepath.Join(outDir, "migration-callers-accounts.yaml")
	repPath := filepath.Join(outDir, "migration-report.md")
	if !force {
		for _, p := range []string{fragPath, repPath} {
			if _, err := os.Lstat(p); err == nil {
				fmt.Fprintf(stderr, "migrate: %s already exists; use a new -out folder, or -force to overwrite it\n", p)
				return 1
			}
		}
	}
	if err := os.WriteFile(fragPath, frag, 0o600); err != nil {
		fmt.Fprintln(stderr, "migrate:", err)
		return 1
	}
	if err := os.WriteFile(repPath, []byte(migrate.Report(res, len(rows))), 0o600); err != nil {
		fmt.Fprintln(stderr, "migrate:", err)
		return 1
	}
	fmt.Fprintf(stdout, "Read %d rows: %d callers, %d CCP accounts written, %d left out.\n", len(rows), len(res.Callers), len(res.Accounts), res.Unmapped)
	fmt.Fprintln(stdout, "Wrote", fragPath)
	fmt.Fprintln(stdout, "Wrote", repPath)
	if n := res.Actions(); n > 0 {
		fmt.Fprintf(stdout, "%d items need a decision: read the report.\n", n)
		return 2
	}
	return 0
}
