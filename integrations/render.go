package integrations

import (
	"fmt"
	"sort"
	"strings"
)

const repoDocs = "https://github.com/Weaverlab-xyz/Credential-Gateway/blob/main/docs/"

func patternLabel(e Entry) string {
	if e.Pattern == "proxy" {
		return "Injecting proxy"
	}
	return "CCP-compatible API"
}

// RenderDoc returns the generated documentation page (docs/<id>.md) for an entry.
func RenderDoc(e Entry) string {
	var b strings.Builder
	w := func(format string, a ...any) { fmt.Fprintf(&b, format, a...) }

	w("<!-- Generated from entries/%s.yaml by `go run ./tools/gen-integration-docs`. Do not edit by hand. -->\n\n", e.ID)
	w("# %s\n\n> %s\n\n", e.Name, e.Summary)
	w("| | |\n|---|---|\n| Vendor | %s |\n| Category | %s |\n| How it works | %s |\n| Vendor documentation | <%s> |\n",
		e.Vendor, e.Category, patternLabel(e), e.DocsURL)
	if e.Pattern == "ccp" {
		status := "Tested against the gateway."
		if e.Status == "from-docs" {
			status = "Written from the tool's public documentation; not yet run against the gateway."
		}
		w("| Status | %s |\n", status)
	}
	w("\n## What it does\n\n%s\n\n", strings.TrimSpace(e.Description))
	w("## What the secret must contain\n\n%s\n\nFields used: %s.\n\n", e.Secret.Describe, codeList(e.Secret.Fields))

	if e.Pattern == "proxy" {
		w("## Set it up\n\n")
		w("1. In the console open **Integrations**, find *%s* and click **Use this integration**. It opens the connector form with the destination and injection already filled in.\n", e.Name)
		if e.HostEditable {
			w("2. Set the destination host to yours (for example `%s`).\n", e.HostHint)
		} else {
			w("2. The destination host is already correct (`%s`).\n", e.Connector.Match.Host)
		}
		w("3. Choose the **Safe** and the **secret** that holds the credential, and click **Test secret reference**.\n")
		w("4. Tick the **callers** that may use it, then **Save**.\n\n")

		w("Or save this as a file in your `connectors/` folder (equivalent to what the console writes):\n\n```yaml\n")
		y, _ := e.ConnectorYAML(e.ID, "my-safe", map[string]string{"path": "prod/" + e.ID + "/credential"}, []string{"my-caller"})
		w("%s```\n\n", y)
		w("The `ref` depends on the Safe type:\n\n")
		w("| Safe | `ref` |\n|---|---|\n")
		w("| Workload Credentials | `path: prod/%s/credential` (folder `prod/%s`, secret `credential`) |\n", e.ID, e.ID)
		w("| Password Safe | `system: <system name>`, `account: <account name>` |\n")
		w("| Secrets Safe | `path: Apps/Integrations`, `title: <secret title>` |\n\n")

		w("## Try it\n\nFrom a machine that matches an allowed caller:\n\n```bash\n%s\n```\n\n", strings.Join(e.Test, "\n"))
		w("The gateway adds the credential and connects to the destination over HTTPS. Check the **Audit** tab to see the request.\n\n")
		w("## What the gateway sends\n\nTested: with the secret below, the connector produces exactly this, and any credential the client supplied is removed first.\n\n")
		if e.Verify.Header != "" {
			w("- Header `%s: %s`\n\n", e.Verify.Header, e.Verify.Value)
		} else {
			w("- Query parameter `%s=%s`\n\n", e.Verify.QueryParam, e.Verify.Value)
		}
	} else {
		w("## Set it up\n\n%s\n\n", strings.TrimSpace(e.Setup))
		w("## Examples\n\n")
		for _, s := range e.Snippets {
			w("**%s**\n\n```%s\n%s```\n\n", s.Title, s.Lang, ensureNL(s.Code))
		}
	}
	if len(e.Notes) > 0 {
		w("## Notes\n\n")
		for _, n := range e.Notes {
			w("- %s\n", n)
		}
		w("\n")
	}
	w("---\n[All integrations](../README.md) | [Admin guide](%sadmin-guide.md) | [Getting started](%sgetting-started.md)\n", repoDocs, repoDocs)
	return b.String()
}

// RenderIndex returns the catalog index (README.md).
func RenderIndex(entries []Entry) string {
	var b strings.Builder
	w := func(format string, a ...any) { fmt.Fprintf(&b, format, a...) }
	w("<!-- Generated from entries/*.yaml by `go run ./tools/gen-integration-docs`. Do not edit by hand. -->\n\n")
	w("# Integrations\n\n")
	w("Ready-made integrations for the Credential Gateway: pick one, point it at a Safe, and applications get the credential without ever holding it.\n\n")
	w("**In the console:** open the **Integrations** tab, search or filter, and click **Use this integration**. It pre-fills the connector form; you choose the Safe and the secret.\n\n")
	w("There are two kinds:\n\n")
	w("- **Injecting proxy**: an HTTP API. The application calls it through the gateway's proxy and the gateway adds the credential. Nothing changes in the application except its proxy setting.\n")
	w("- **CCP-compatible API**: a tool that already fetches credentials from a CCP-style endpoint. It only changes its base URL.\n\n")
	w("%d integrations. Each page lists what the secret must contain, the connector, a test command, and exactly what the gateway sends.\n\n", len(entries))

	byCat := map[string][]Entry{}
	var cats []string
	for _, e := range entries {
		if _, ok := byCat[e.Category]; !ok {
			cats = append(cats, e.Category)
		}
		byCat[e.Category] = append(byCat[e.Category], e)
	}
	sort.Strings(cats)
	for _, c := range cats {
		w("## %s\n\n| Integration | Vendor | How | Secret needs |\n|---|---|---|---|\n", c)
		for _, e := range byCat[c] {
			w("| [%s](docs/%s.md) | %s | %s | %s |\n", e.Name, e.ID, e.Vendor, patternLabel(e), codeList(e.Secret.Fields))
		}
		w("\n")
	}
	w("## Not supported yet\n\n")
	w("- APIs that need **more than one credential header** (for example Datadog's API key plus application key): a connector injects one header.\n")
	w("- APIs that sign each request (**AWS SigV4**) or need an OAuth **token exchange** before each call: out of scope.\n")
	w("- Other CCP filters such as `UserName` or `Address` (the CCP endpoint supports Safe, Folder and Object).\n\n")
	w("## Add your own\n\n")
	w("Copy a file in `integrations/entries/`, change it, and run `go run ./tools/gen-integration-docs` to regenerate these pages. ")
	w("The tests check that the entry is complete, that the connector produces exactly the header or parameter you declare under `verify`, and that the generated pages are up to date. ")
	w("Pull requests are welcome; see [CONTRIBUTING.md](../CONTRIBUTING.md).\n")
	return b.String()
}

func codeList(items []string) string {
	q := make([]string, len(items))
	for i, s := range items {
		q[i] = "`" + s + "`"
	}
	return strings.Join(q, ", ")
}

func ensureNL(s string) string {
	if strings.HasSuffix(s, "\n") {
		return s
	}
	return s + "\n"
}
