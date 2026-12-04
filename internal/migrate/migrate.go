// Package migrate turns an inventory of CyberArk CCP applications and accounts (a CSV file the
// operator produces) into a starter Credential Gateway configuration: callers and CCP accounts.
//
// It reads one file and writes text. It never contacts CyberArk or the gateway's Safes, never reads a
// secret, and never guesses what the gateway cannot know: an account with no Safe and secret reference
// is reported, not invented, and a caller with nothing stronger than an AppID is written disabled.
package migrate

import (
	"bytes"
	"encoding/csv"
	"fmt"
	"io"
	"net"
	"regexp"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/Weaverlab-xyz/Credential-Gateway/internal/config"
)

// maxInventory is the largest inventory file Parse accepts.
const maxInventory = 8 << 20

// Columns of the inventory file. The first three are required.
var columns = []string{"app_id", "safe", "object", "username", "address", "database", "policy_id",
	"allowed_machines", "client_cert_cn", "client_cert_dns", "provider", "ref", "content_field", "notes"}

// Template is an example inventory file, with one complete row and one the operator still has to map.
const Template = `app_id,safe,object,username,address,database,policy_id,allowed_machines,client_cert_cn,client_cert_dns,provider,ref,content_field,notes
billing,Prod,db-reader,svc-billing,db01.corp.example,orders,Linux-90d,10.1.2.0/24;10.1.3.15,,billing.corp.example,ps-prod,system=db01;account=svc-billing,,complete row
reporting,Prod,report-api,,,,,10.9.0.4,,,,,,"no Safe or secret chosen yet: the report will list it"
`

// Finding is something the operator should read. Level "action" means a decision is needed before the
// result is safe or complete; "note" is information.
type Finding struct {
	Level string
	Where string
	Msg   string
}

// Row is one application-account pair from the inventory.
type Row struct {
	Line                                  int
	AppID, Safe, Object                   string
	UserName, Address, Database, PolicyID string
	AllowedMachines                       []string
	CertCN, CertDNS                       string
	Provider                              string
	Ref                                   map[string]string
	ContentField                          string
}

// Result is what Build produces.
type Result struct {
	Callers  []config.Caller
	Accounts []config.CCPAccount
	Findings []Finding
	// Apps maps an application's AppID to the caller name it became.
	Apps map[string]string
	// Unmapped counts accounts left out because no Safe and secret reference was given or valid.
	Unmapped int
}

// Actions counts the findings that need a decision.
func (r Result) Actions() int {
	n := 0
	for _, f := range r.Findings {
		if f.Level == "action" {
			n++
		}
	}
	return n
}

// Parse reads the inventory. Columns are matched by header name, so their order does not matter and a
// spreadsheet's extra columns are ignored (with a note). A leading byte-order mark is accepted.
func Parse(r io.Reader) ([]Row, []Finding, error) {
	raw, err := io.ReadAll(io.LimitReader(r, maxInventory+1))
	if err != nil {
		return nil, nil, err
	}
	if len(raw) > maxInventory {
		// Reading less would cut a row in two and could parse as a different, valid row.
		return nil, nil, fmt.Errorf("the inventory is larger than %d MB; split it into several files", maxInventory>>20)
	}
	raw = bytes.TrimPrefix(raw, []byte("\xef\xbb\xbf"))
	cr := csv.NewReader(bytes.NewReader(raw))
	cr.FieldsPerRecord = -1
	cr.TrimLeadingSpace = true
	recs, err := cr.ReadAll()
	if err != nil {
		return nil, nil, fmt.Errorf("the inventory is not valid CSV: %w", err)
	}
	if len(recs) < 2 {
		return nil, nil, fmt.Errorf("the inventory needs a header row and at least one account row (run `ccgateway migrate -template` for an example)")
	}
	idx := map[string]int{}
	var findings []Finding
	known := map[string]bool{}
	for _, c := range columns {
		known[c] = true
	}
	for i, h := range recs[0] {
		h = strings.ToLower(strings.TrimSpace(h))
		if h == "" {
			continue
		}
		if !known[h] {
			findings = append(findings, Finding{"note", "column " + h, "not a column this tool uses; ignored"})
			continue
		}
		idx[h] = i
	}
	for _, need := range []string{"app_id", "safe", "object"} {
		if _, ok := idx[need]; !ok {
			return nil, nil, fmt.Errorf("the inventory has no %q column", need)
		}
	}
	get := func(rec []string, col string) string {
		i, ok := idx[col]
		if !ok || i >= len(rec) {
			return ""
		}
		return strings.TrimSpace(rec[i])
	}
	var rows []Row
	for n, rec := range recs[1:] {
		line := n + 2
		if len(rec) == 1 && strings.TrimSpace(rec[0]) == "" {
			continue
		}
		row := Row{Line: line, AppID: get(rec, "app_id"), Safe: get(rec, "safe"), Object: get(rec, "object"),
			UserName: get(rec, "username"), Address: get(rec, "address"), Database: get(rec, "database"), PolicyID: get(rec, "policy_id"),
			CertCN: get(rec, "client_cert_cn"), CertDNS: get(rec, "client_cert_dns"),
			Provider: get(rec, "provider"), ContentField: get(rec, "content_field"),
			AllowedMachines: splitList(get(rec, "allowed_machines"))}
		if row.AppID == "" || row.Safe == "" || row.Object == "" {
			findings = append(findings, Finding{"action", fmt.Sprintf("line %d", line), "app_id, safe and object are all required; this row is skipped"})
			continue
		}
		if ref := get(rec, "ref"); ref != "" {
			m, err := parseRef(ref)
			if err != nil {
				findings = append(findings, Finding{"action", fmt.Sprintf("line %d (%s/%s)", line, row.Safe, row.Object), err.Error() + "; the Safe and secret reference is ignored"})
			} else {
				row.Ref = m
			}
		}
		rows = append(rows, row)
	}
	if len(rows) == 0 {
		return nil, findings, fmt.Errorf("the inventory has no usable account rows")
	}
	return rows, findings, nil
}

func splitList(s string) []string {
	f := strings.FieldsFunc(s, func(r rune) bool { return r == ';' || r == ',' || r == ' ' || r == '\n' })
	return f
}

// parseRef reads "key=value;key=value".
func parseRef(s string) (map[string]string, error) {
	out := map[string]string{}
	for _, part := range strings.Split(s, ";") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		k, v, ok := strings.Cut(part, "=")
		k, v = strings.TrimSpace(k), strings.TrimSpace(v)
		if !ok || k == "" || v == "" {
			return nil, fmt.Errorf("ref %q must look like key=value;key=value", s)
		}
		out[k] = v
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("ref is empty")
	}
	return out, nil
}

// refKeys are the reference keys each kind of Safe understands.
var refKeys = map[string][]string{
	"passwordsafe":  {"system", "account"},
	"secretssafe":   {"title", "path"},
	"workloadcreds": {"name", "folder", "path", "kind"},
}

var nonName = regexp.MustCompile(`[^a-z0-9_-]+`)

func slug(s string) string {
	s = nonName.ReplaceAllString(strings.ToLower(strings.TrimSpace(s)), "-")
	s = strings.Trim(s, "-_")
	if s == "" {
		return "app"
	}
	return s
}

type appSpec struct {
	id    string
	cidrs []string
	cns   []string
	dnss  []string
	// hosts lists allowed machines given as names; the gateway matches addresses, not names.
	hosts []string
}

func addUnique(list []string, v string) []string {
	for _, x := range list {
		if x == v {
			return list
		}
	}
	return append(list, v)
}

// normalizeMachine turns an allowed-machines entry into a CIDR, or reports it as a host name.
func normalizeMachine(m string) (cidr string, host bool) {
	if _, n, err := net.ParseCIDR(m); err == nil {
		return n.String(), false
	}
	if ip := net.ParseIP(m); ip != nil {
		if ip.To4() != nil {
			return ip.String() + "/32", false
		}
		return ip.String() + "/128", false
	}
	return "", true
}

// Build maps the inventory onto gateway callers and CCP accounts. existing, when not nil, is the
// operator's current configuration: its Safes decide which providers and reference keys are valid,
// and names already in use are avoided.
func Build(rows []Row, existing *config.Config) Result {
	res := Result{Apps: map[string]string{}}
	providerType := map[string]string{} // name -> type, when known
	haveProviders := false
	usedCallers := map[string]bool{}
	haveAccount := map[string]bool{}
	if existing != nil {
		haveProviders = true
		for _, p := range existing.Providers {
			providerType[p.Name] = p.Type
		}
		for _, c := range existing.Callers {
			usedCallers[c.Name] = true
		}
		for _, a := range existing.Accounts {
			haveAccount[a.Safe+"\x00"+a.Object] = true
		}
	}

	// applications, in first-seen order
	var order []string
	specs := map[string]*appSpec{}
	for _, r := range rows {
		s := specs[r.AppID]
		if s == nil {
			s = &appSpec{id: r.AppID}
			specs[r.AppID] = s
			order = append(order, r.AppID)
		}
		for _, m := range r.AllowedMachines {
			if cidr, host := normalizeMachine(m); host {
				s.hosts = addUnique(s.hosts, m)
			} else {
				s.cidrs = addUnique(s.cidrs, cidr)
			}
		}
		if r.CertCN != "" {
			s.cns = addUnique(s.cns, r.CertCN)
		}
		if r.CertDNS != "" {
			s.dnss = addUnique(s.dnss, r.CertDNS)
		}
	}
	for _, id := range order {
		s := specs[id]
		name := slug(id)
		if usedCallers[name] {
			name += "-migrated"
		}
		for usedCallers[name] {
			name += "-2"
		}
		usedCallers[name] = true
		res.Apps[id] = name
		c := config.Caller{Name: name, AppID: id, CIDRs: s.cidrs, CertDNS: s.dnss}
		where := "application " + id
		if len(s.cns) > 0 {
			c.CertCN = s.cns[0]
		}
		if len(s.cns) > 1 {
			res.Findings = append(res.Findings, Finding{"action", where, fmt.Sprintf("several certificate common names (%s); a caller takes one, so %q was used. Add a caller for each of the others, or use client_cert_dns", strings.Join(s.cns, ", "), s.cns[0])})
		}
		for _, h := range s.hosts {
			res.Findings = append(res.Findings, Finding{"action", where, fmt.Sprintf("allowed machine %q is a host name; the gateway matches network addresses, so it was left out. Add its IP address or range to allowed_machines", h)})
		}
		for _, cidr := range c.CIDRs {
			if _, n, err := net.ParseCIDR(cidr); err == nil {
				if ones, bits := n.Mask.Size(); (bits == 32 && ones < 8) || (bits == 128 && ones < 32) {
					res.Findings = append(res.Findings, Finding{"action", where, fmt.Sprintf("allowed machines include %s, which is almost everything: it does not identify this application. Narrow it to the application's own addresses", cidr)})
				}
			}
		}
		if len(c.CIDRs) == 0 && c.CertCN == "" && len(c.CertDNS) == 0 {
			c.Disabled = true
			res.Findings = append(res.Findings, Finding{"action", where, "nothing stronger than the AppID is known (no network address and no client certificate), and an AppID is only a label anyone can type. The caller is written disabled: add a network range, client certificate or token, then remove `disabled: true`"})
		}
		res.Callers = append(res.Callers, c)
	}

	// accounts, merged by safe + object
	type acctSpec struct {
		a       config.CCPAccount
		callers []string
		line    int
	}
	accts := map[string]*acctSpec{}
	var aorder []string
	for _, r := range rows {
		key := r.Safe + "\x00" + r.Object
		where := fmt.Sprintf("%s/%s", r.Safe, r.Object)
		if haveAccount[key] {
			if accts[key] == nil {
				res.Findings = append(res.Findings, Finding{"note", where, "already defined in your configuration; left as it is"})
				accts[key] = &acctSpec{} // remember, so the note is said once
			}
			continue
		}
		s := accts[key]
		if s == nil {
			s = &acctSpec{line: r.Line}
			s.a = config.CCPAccount{Safe: r.Safe, Object: r.Object, Provider: r.Provider, Ref: r.Ref,
				UserName: r.UserName, Address: r.Address, Database: r.Database, PolicyID: r.PolicyID, ContentField: r.ContentField}
			accts[key] = s
			aorder = append(aorder, key)
		} else {
			merge := func(have *string, want, field string) {
				if want == "" {
					return
				}
				if *have == "" {
					*have = want
				} else if *have != want {
					res.Findings = append(res.Findings, Finding{"action", where, fmt.Sprintf("%s differs between rows (%q and %q); %q was kept", field, *have, want, *have)})
				}
			}
			merge(&s.a.Provider, r.Provider, "provider")
			merge(&s.a.UserName, r.UserName, "username")
			merge(&s.a.Address, r.Address, "address")
			merge(&s.a.Database, r.Database, "database")
			merge(&s.a.PolicyID, r.PolicyID, "policy_id")
			merge(&s.a.ContentField, r.ContentField, "content_field")
			if len(r.Ref) > 0 {
				if len(s.a.Ref) == 0 {
					s.a.Ref = r.Ref
				} else if fmt.Sprint(s.a.Ref) != fmt.Sprint(r.Ref) {
					res.Findings = append(res.Findings, Finding{"action", where, "the Safe and secret reference differs between rows; the first was kept"})
				}
			}
		}
		s.callers = addUnique(s.callers, res.Apps[r.AppID])
	}
	sort.SliceStable(aorder, func(i, j int) bool { return false })
	for _, key := range aorder {
		s := accts[key]
		a := s.a
		where := fmt.Sprintf("%s/%s", a.Safe, a.Object)
		a.Callers = s.callers
		switch {
		case a.Provider == "" || len(a.Ref) == 0:
			res.Unmapped++
			res.Findings = append(res.Findings, Finding{"action", where, "no Safe and secret reference (provider and ref columns), so it was left out. Choose which BeyondTrust Safe and secret serves it, then add the row's provider and ref"})
			continue
		case haveProviders && providerType[a.Provider] == "":
			res.Unmapped++
			res.Findings = append(res.Findings, Finding{"action", where, fmt.Sprintf("provider %q is not a Safe in your configuration, so it was left out", a.Provider)})
			continue
		}
		valid := refKeys[providerType[a.Provider]]
		if len(valid) == 0 {
			// unknown type (no -config): accept any key the three kinds of Safe use
			for _, ks := range refKeys {
				valid = append(valid, ks...)
			}
		}
		bad := ""
		for k := range a.Ref {
			ok := false
			for _, v := range valid {
				if k == v {
					ok = true
				}
			}
			if !ok {
				bad = k
			}
		}
		if bad != "" {
			res.Unmapped++
			res.Findings = append(res.Findings, Finding{"action", where, fmt.Sprintf("ref key %q is not one this kind of Safe uses (%s), so the account was left out", bad, strings.Join(valid, ", "))})
			continue
		}
		res.Accounts = append(res.Accounts, a)
	}

	// the result must be a configuration the gateway would accept
	probe := config.Config{}
	seen := map[string]bool{}
	if existing != nil {
		for _, p := range existing.Providers {
			probe.Providers = append(probe.Providers, p)
			seen[p.Name] = true
		}
		probe.Callers = append(probe.Callers, existing.Callers...)
		probe.Accounts = append(probe.Accounts, existing.Accounts...)
	}
	for _, a := range res.Accounts {
		if !seen[a.Provider] {
			probe.Providers = append(probe.Providers, config.ProviderConfig{Name: a.Provider, Type: "workloadcreds"})
			seen[a.Provider] = true
		}
	}
	probe.Callers = append(probe.Callers, cloneCallers(res.Callers)...)
	probe.Accounts = append(probe.Accounts, res.Accounts...)
	if err := probe.Validate(); err != nil {
		res.Findings = append(res.Findings, Finding{"action", "generated configuration", "would not pass the gateway's own validation: " + err.Error()})
	}
	return res
}

func cloneCallers(in []config.Caller) []config.Caller {
	out := make([]config.Caller, len(in))
	copy(out, in)
	return out
}

type fragment struct {
	Callers  []config.Caller     `yaml:"callers"`
	Accounts []config.CCPAccount `yaml:"ccp_accounts"`
}

// Fragment renders the callers and ccp_accounts to merge into config.yaml.
func Fragment(res Result) ([]byte, error) {
	var b bytes.Buffer
	b.WriteString("# Generated by `ccgateway migrate` from a CyberArk CCP inventory. Review it, then merge these two sections\n")
	b.WriteString("# into your config.yaml (or paste them into your Helm values). See migration-report.md for what needs a decision.\n")
	b.WriteString("# Nothing here is a secret: Safes and credentials are referenced by name, never held.\n")
	body, err := yaml.Marshal(fragment{Callers: res.Callers, Accounts: res.Accounts})
	if err != nil {
		return nil, err
	}
	b.Write(body)
	return b.Bytes(), nil
}

// Report is a plain-text account of what was written and what still needs a person.
func Report(res Result, rows int) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# Migration report\n\n")
	fmt.Fprintf(&b, "Read %d inventory rows. Wrote %d callers and %d CCP accounts.\n", rows, len(res.Callers), len(res.Accounts))
	disabled := 0
	for _, c := range res.Callers {
		if c.Disabled {
			disabled++
		}
	}
	fmt.Fprintf(&b, "%d accounts were left out for want of a Safe and secret reference; %d callers were written disabled.\n", res.Unmapped, disabled)
	fmt.Fprintf(&b, "%d items need a decision.\n\n", res.Actions())
	fmt.Fprintf(&b, "## Applications and the callers they became\n\n| AppID | Caller | Matched on |\n|---|---|---|\n")
	for _, c := range res.Callers {
		var on []string
		if len(c.CIDRs) > 0 {
			on = append(on, "network "+strings.Join(c.CIDRs, ", "))
		}
		if c.CertCN != "" {
			on = append(on, "certificate CN "+c.CertCN)
		}
		if len(c.CertDNS) > 0 {
			on = append(on, "certificate DNS "+strings.Join(c.CertDNS, ", "))
		}
		m := strings.Join(on, "; ")
		if c.Disabled {
			m = "NOTHING (disabled)"
		}
		fmt.Fprintf(&b, "| %s | %s | %s |\n", c.AppID, c.Name, m)
	}
	var actions, notes []Finding
	for _, f := range res.Findings {
		if f.Level == "action" {
			actions = append(actions, f)
		} else {
			notes = append(notes, f)
		}
	}
	b.WriteString("\n## Needs a decision\n\n")
	if len(actions) == 0 {
		b.WriteString("Nothing.\n")
	}
	for _, f := range actions {
		fmt.Fprintf(&b, "- **%s**: %s\n", f.Where, f.Msg)
	}
	if len(notes) > 0 {
		b.WriteString("\n## Notes\n\n")
		for _, f := range notes {
			fmt.Fprintf(&b, "- %s: %s\n", f.Where, f.Msg)
		}
	}
	b.WriteString("\n## Next\n\n1. Resolve the items above and run the command again until none are left.\n2. Merge `migration-callers-accounts.yaml` into your configuration.\n3. Run `ccgateway check -config config.yaml`.\n4. Pilot one application, as the migration guide describes.\n")
	return b.String()
}
