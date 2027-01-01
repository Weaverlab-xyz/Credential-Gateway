// Command ccgateway-agent is a PROTOTYPE of the device agent: a local MCP server that a chat client starts, which
// proves this computer (a SPIRE X.509-SVID) and the person using it (an OIDC sign-in) to the gateway's reverse
// proxy. It is not part of a release. See docs/design/device-agent.md.
package main

import (
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"runtime"
	"strings"
	"time"

	"github.com/Weaverlab-xyz/Credential-Gateway/internal/deviceagent"
)

func main() {
	log.SetFlags(log.Ltime)
	log.SetPrefix("ccgateway-agent: ") // stderr: stdout carries only MCP
	if err := run(); err != nil {
		log.Fatal(err)
	}
}

func run() error {
	workload := "unix:///tmp/spire-agent/public/api.sock"
	if runtime.GOOS == "windows" {
		workload = `npipe:spire-agent\public\api` // SPIRE's default named pipe
	}
	gateway := flag.String("url", "", "the connector's URL on the gateway, e.g. https://gateway.example.com:8443/pathfinder")
	issuer := flag.String("issuer", "", "the OIDC issuer, e.g. https://login.microsoftonline.com/<tenant-id>/v2.0")
	client := flag.String("client-id", "", "this agent's application (client) ID: a public client with redirect URI http://localhost")
	scope := flag.String("scope", "", "the scopes to ask for, separated by spaces, e.g. api://<app-id>/mcp.access")
	flag.StringVar(&workload, "workload-api", workload, "the SPIRE agent's address")
	gatewayID := flag.String("gateway-id", "", "verify the gateway by this SPIFFE ID (when it uses tls_spiffe)")
	caFile := flag.String("ca-file", "", "verify the gateway with this CA instead of the system's")
	check := flag.Bool("check", false, "test both proofs against the gateway, say what happened, and exit")
	flag.Parse()

	u, err := url.Parse(*gateway)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return errors.New("-url must be an https URL")
	}
	if *issuer == "" || *client == "" || *scope == "" {
		return errors.New("-issuer, -client-id and -scope are required")
	}
	if *gatewayID != "" && *caFile != "" {
		return errors.New("use -gateway-id or -ca-file, not both")
	}
	var roots *x509.CertPool
	if *caFile != "" {
		pem, err := os.ReadFile(*caFile)
		if err != nil {
			return err
		}
		roots = x509.NewCertPool()
		if !roots.AppendCertsFromPEM(pem) {
			return fmt.Errorf("%s holds no certificate", *caFile)
		}
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	dev, err := deviceagent.NewDevice(ctx, workload, *gatewayID, roots)
	if err != nil {
		return err
	}
	defer dev.Close()
	id, until, err := dev.Identity()
	if err != nil {
		return err
	}
	log.Printf("device: %s (current SVID ends %s)", id, until.Local().Format(time.RFC3339))
	person := &deviceagent.SignIn{Issuer: *issuer, ClientID: *client, Scopes: strings.Fields(*scope), Open: openBrowser, Logf: log.Printf}
	b := &deviceagent.Bridge{URL: *gateway, Device: dev, Tokens: person, Logf: log.Printf}
	if !*check {
		return b.Run(ctx, os.Stdin, os.Stdout)
	}
	tok, err := person.Token(ctx)
	if err != nil {
		return err
	}
	log.Printf("person: signed in; the gateway's caller must match %s", describe(tok))
	if err := b.Check(ctx); err != nil {
		return err
	}
	log.Print("ok: the gateway accepted the device and the person")
	return nil
}

// describe lists the claims a caller rule is written against, so a mismatch can be seen. The token is not printed.
func describe(tok string) string {
	parts := strings.Split(tok, ".")
	if len(parts) != 3 {
		return "(this is not a JWT, so the gateway cannot check it)"
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	var c map[string]any
	if err != nil || json.Unmarshal(raw, &c) != nil {
		return "(unreadable token)"
	}
	var out []string
	for _, k := range []string{"iss", "aud", "tid", "scp", "ver"} {
		if v, ok := c[k]; ok {
			out = append(out, fmt.Sprintf("%s=%v", k, v))
		}
	}
	return strings.Join(out, " ")
}

func openBrowser(u string) error {
	switch runtime.GOOS {
	case "windows":
		return exec.Command("rundll32", "url.dll,FileProtocolHandler", u).Start() //nolint:gosec // the identity provider's own sign-in URL, passed as one argument with no shell
	case "darwin":
		return exec.Command("open", u).Start() //nolint:gosec // as above
	}
	return exec.Command("xdg-open", u).Start() //nolint:gosec // as above
}
