//go:build windows

package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/eventlog"
	"golang.org/x/sys/windows/svc/mgr"

	"github.com/Weaverlab-xyz/Credential-Gateway/internal/config"
)

const (
	defaultServiceName = "CredentialGateway"
	// A private, least-privilege account that only this service uses. LocalSystem (what Windows picks if none
	// is set) would be far too powerful, and LocalService is shared with other services.
	defaultAccount = "virtual"
)

func isWindowsService() bool {
	ok, err := svc.IsWindowsService()
	return err == nil && ok
}

// ---------- running under the Service Control Manager ----------

type serviceHandler struct{ cfgPath string }

func (h *serviceHandler) Execute(_ []string, req <-chan svc.ChangeRequest, status chan<- svc.Status) (bool, uint32) {
	const accepted = svc.AcceptStop | svc.AcceptShutdown
	status <- svc.Status{State: svc.StartPending}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- run(ctx, h.cfgPath) }()
	status <- svc.Status{State: svc.Running, Accepts: accepted}
	for {
		select {
		case err := <-done: // the gateway stopped by itself (e.g. a listener failed)
			if err != nil {
				log.Printf("ERROR: gateway stopped: %v", err)
				return true, 1 // service-specific exit code; recovery actions restart it
			}
			return false, 0
		case c := <-req:
			switch c.Cmd {
			case svc.Interrogate:
				status <- c.CurrentStatus
			case svc.Stop, svc.Shutdown:
				status <- svc.Status{State: svc.StopPending}
				cancel()
				select {
				case err := <-done:
					if err != nil {
						log.Printf("ERROR: gateway stopped with an error: %v", err)
					}
				case <-time.After(20 * time.Second):
					log.Printf("WARNING: gateway did not stop within 20s")
				}
				return false, 0
			}
		}
	}
}

// eventLogWriter sends the standard logger's output to the Windows Event Log.
type eventLogWriter struct{ l *eventlog.Log }

func (w eventLogWriter) Write(p []byte) (int, error) {
	msg := strings.TrimSpace(string(p))
	switch {
	case strings.HasPrefix(msg, "ERROR"), strings.HasPrefix(msg, "AUDIT"):
		_ = w.l.Error(1, msg)
	case strings.HasPrefix(msg, "WARNING"):
		_ = w.l.Warning(1, msg)
	default:
		_ = w.l.Info(1, msg)
	}
	return len(p), nil
}

func runAsService(cfgPath string) error {
	if l, err := eventlog.Open(defaultServiceName); err == nil {
		defer func() { _ = l.Close() }()
		log.SetFlags(0)
		log.SetOutput(eventLogWriter{l})
	}
	return svc.Run(defaultServiceName, &serviceHandler{cfgPath: cfgPath})
}

// ---------- ccgateway service install|uninstall|start|stop|status ----------

func serviceCommand(args []string) {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "usage: ccgateway service install|uninstall|start|stop|status [flags]")
		os.Exit(2)
	}
	fs := flag.NewFlagSet("service "+args[0], flag.ExitOnError)
	cfg := fs.String("config", "config.yaml", "config file the service should use (install)")
	name := fs.String("name", defaultServiceName, "service name")
	account := fs.String("account", defaultAccount, `account the service runs as (install); "virtual" means a private NT SERVICE\<name> account only this service uses`)
	startNow := fs.Bool("start", false, "start the service after installing (install)")
	_ = fs.Parse(args[1:])

	var err error
	switch args[0] {
	case "install":
		err = installService(*name, *cfg, resolveAccount(*account, *name), *startNow)
	case "uninstall":
		err = withService(*name, func(s *mgr.Service) error {
			_, _ = s.Control(svc.Stop)
			if err := s.Delete(); err != nil {
				return err
			}
			_ = eventlog.Remove(*name)
			fmt.Printf("Service %q removed.\n", *name)
			return nil
		})
	case "start":
		err = withService(*name, func(s *mgr.Service) error { return s.Start() })
	case "stop":
		err = withService(*name, func(s *mgr.Service) error { _, e := s.Control(svc.Stop); return e })
	case "status":
		err = withService(*name, func(s *mgr.Service) error {
			st, e := s.Query()
			if e != nil {
				return e
			}
			fmt.Printf("%s: %s\n", *name, stateName(st.State))
			return nil
		})
	default:
		err = fmt.Errorf("unknown service command %q", args[0])
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func stateName(s svc.State) string {
	switch s {
	case svc.Stopped:
		return "stopped"
	case svc.StartPending:
		return "starting"
	case svc.StopPending:
		return "stopping"
	case svc.Running:
		return "running"
	}
	return fmt.Sprintf("state %d", s)
}

func withService(name string, f func(*mgr.Service) error) error {
	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("cannot reach the Service Control Manager (run from an elevated prompt): %w", err)
	}
	defer func() { _ = m.Disconnect() }()
	s, err := m.OpenService(name)
	if err != nil {
		return fmt.Errorf("service %q not found: %w", name, err)
	}
	defer func() { _ = s.Close() }()
	return f(s)
}

// resolveAccount expands the shorthand "virtual" into the service's own virtual account. A virtual account
// is private to one service, unlike LocalService, which every service running as it shares (and so can
// read whatever one of them is given access to).
func resolveAccount(account, name string) string {
	if strings.EqualFold(account, "virtual") {
		return `NT SERVICE\` + name
	}
	return account
}

// sharedAccount reports whether an account is one that other services commonly run as too.
// isVirtualAccount reports whether an account is this service's own virtual account.
func isVirtualAccount(account, name string) bool {
	return strings.EqualFold(account, `NT SERVICE\`+name)
}

func sharedAccount(account string) bool {
	switch strings.ToLower(account) {
	case `nt authority\localservice`, `nt authority\networkservice`, `nt authority\system`, "localsystem":
		return true
	}
	return false
}

func installService(name, cfgPath, account string, startNow bool) error {
	if startNow && isVirtualAccount(account, name) {
		return fmt.Errorf("-start cannot be used with the virtual account: it does not exist until the service is installed, so it cannot be granted the config folder first. Install, run the icacls command it prints, then run `ccgateway service start`")
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	cfgAbs, err := filepath.Abs(cfgPath)
	if err != nil {
		return err
	}
	// Fail now, with a clear message, instead of at first start.
	if _, err := config.Load(cfgAbs); err != nil {
		return fmt.Errorf("the config %s is not valid, fix it before installing: %w", cfgAbs, err)
	}
	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("cannot reach the Service Control Manager (run from an elevated prompt): %w", err)
	}
	defer func() { _ = m.Disconnect() }()
	if s, err := m.OpenService(name); err == nil {
		_ = s.Close()
		return fmt.Errorf("service %q already exists; run `ccgateway service uninstall` first", name)
	}
	s, err := m.CreateService(name, exe, mgr.Config{
		DisplayName:      "Credential Gateway",
		Description:      "Injects BeyondTrust safe credentials for applications (CCP-compatible API and injecting proxy).",
		StartType:        mgr.StartAutomatic,
		DelayedAutoStart: true,
		ServiceStartName: account,
	}, "-config", cfgAbs)
	if err != nil {
		return err
	}
	defer func() { _ = s.Close() }()
	// Restart after failures; reset the failure counter after a day.
	_ = s.SetRecoveryActions([]mgr.RecoveryAction{
		{Type: mgr.ServiceRestart, Delay: 5 * time.Second},
		{Type: mgr.ServiceRestart, Delay: 30 * time.Second},
		{Type: mgr.ServiceRestart, Delay: 2 * time.Minute},
	}, 24*3600)
	_ = eventlog.InstallAsEventCreate(name, eventlog.Info|eventlog.Warning|eventlog.Error)

	fmt.Printf("Service %q installed (runs as %s, config %s).\n", name, account, cfgAbs)
	fmt.Printf("The service account must be able to read the config folder and certificates and write the audit log and\n")
	fmt.Printf("connectors folder. For example:\n  icacls \"%s\" /grant \"%s:(OI)(CI)M\"\n", filepath.Dir(cfgAbs), account)
	if sharedAccount(account) {
		fmt.Printf("\nNote: %s is shared by other services on this machine, and any of them can read what you grant it here\n", account)
		fmt.Printf("(the admin token, certificates and secret files). To give this service a private identity, reinstall with\n")
		fmt.Printf("  ccgateway service install -account virtual\n")
		fmt.Printf("and grant NT SERVICE\\%s the folder instead (that account exists once the service is installed).\n", name)
	}
	if isVirtualAccount(account, name) {
		fmt.Println("\nThis account exists now. Grant it the folder with the command above, then run `ccgateway service start`;")
		fmt.Println("the service cannot start before it can read its config.")
	}
	if startNow {
		if err := s.Start(); err != nil {
			return fmt.Errorf("installed, but could not start: %w", err)
		}
		fmt.Println("Service started.")
	} else {
		fmt.Printf("Start it with: ccgateway service start   (logs go to the Windows Event Log, source %q)\n", name)
	}
	return nil
}
