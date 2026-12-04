package migrate

import (
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/Weaverlab-xyz/Credential-Gateway/internal/config"
)

func mustParse(t *testing.T, csv string) []Row {
	t.Helper()
	rows, _, err := Parse(strings.NewReader(csv))
	if err != nil {
		t.Fatal(err)
	}
	return rows
}

func hasFinding(r Result, level, sub string) bool {
	for _, f := range r.Findings {
		if f.Level == level && strings.Contains(f.Msg, sub) {
			return true
		}
	}
	return false
}

func TestTemplateParsesAndMaps(t *testing.T) {
	rows := mustParse(t, Template)
	res := Build(rows, nil)
	if len(res.Callers) != 2 || len(res.Accounts) != 1 {
		t.Fatalf("callers=%d accounts=%d", len(res.Callers), len(res.Accounts))
	}
	if res.Unmapped != 1 {
		t.Fatalf("unmapped=%d", res.Unmapped)
	}
	a := res.Accounts[0]
	if a.Safe != "Prod" || a.Object != "db-reader" || a.Provider != "ps-prod" || a.Ref["system"] != "db01" || a.Database != "orders" {
		t.Fatalf("account: %+v", a)
	}
	c := res.Callers[0]
	if c.AppID != "billing" || len(c.CIDRs) != 2 || c.CIDRs[0] != "10.1.2.0/24" || c.CIDRs[1] != "10.1.3.15/32" || c.CertDNS[0] != "billing.corp.example" {
		t.Fatalf("caller: %+v", c)
	}
	if c.Disabled {
		t.Fatal("a caller with a network range must not be disabled")
	}
}

func TestWeakCallerIsDisabled(t *testing.T) {
	res := Build(mustParse(t, "app_id,safe,object,provider,ref\nweb,S,O,p,title=x\n"), nil)
	if !res.Callers[0].Disabled {
		t.Fatal("an AppID-only caller must be written disabled")
	}
	if !hasFinding(res, "action", "only a label") && !hasFinding(res, "action", "AppID") {
		t.Fatalf("expected an action finding: %+v", res.Findings)
	}
	if res.Actions() == 0 {
		t.Fatal("Actions should count it")
	}
}

func TestHostNameMachineIsReported(t *testing.T) {
	res := Build(mustParse(t, "app_id,safe,object,allowed_machines,provider,ref\nweb,S,O,app01.corp;10.0.0.1,p,title=x\n"), nil)
	if len(res.Callers[0].CIDRs) != 1 || res.Callers[0].CIDRs[0] != "10.0.0.1/32" {
		t.Fatalf("cidrs: %v", res.Callers[0].CIDRs)
	}
	if !hasFinding(res, "action", "host name") {
		t.Fatal("expected host name finding")
	}
}

func TestMultipleAppsShareAccountAndMerge(t *testing.T) {
	csv := "app_id,safe,object,allowed_machines,provider,ref\na1,S,O,10.0.0.1,p,title=x\na2,S,O,10.0.0.2,p,title=x\n"
	res := Build(mustParse(t, csv), nil)
	if len(res.Accounts) != 1 || len(res.Accounts[0].Callers) != 2 {
		t.Fatalf("accounts: %+v", res.Accounts)
	}
}

func TestUnknownProviderAgainstExistingConfig(t *testing.T) {
	existing := &config.Config{Providers: []config.ProviderConfig{{Name: "ps", Type: "passwordsafe"}}}
	res := Build(mustParse(t, "app_id,safe,object,allowed_machines,provider,ref\na,S,O,10.0.0.1,nope,system=x\n"), existing)
	if len(res.Accounts) != 0 || res.Unmapped != 1 || !hasFinding(res, "action", "not a Safe in your configuration") {
		t.Fatalf("%+v", res)
	}
}

func TestBadRefKeyForType(t *testing.T) {
	existing := &config.Config{Providers: []config.ProviderConfig{{Name: "ps", Type: "passwordsafe"}}}
	res := Build(mustParse(t, "app_id,safe,object,allowed_machines,provider,ref\na,S,O,10.0.0.1,ps,title=x\n"), existing)
	if len(res.Accounts) != 0 || !hasFinding(res, "action", "ref key") {
		t.Fatalf("%+v", res)
	}
}

func TestCallerNameCollisionAvoided(t *testing.T) {
	existing := &config.Config{
		Providers: []config.ProviderConfig{{Name: "ps", Type: "passwordsafe"}},
		Callers:   []config.Caller{{Name: "billing", AppID: "other", CIDRs: []string{"10.0.0.0/8"}}},
	}
	res := Build(mustParse(t, "app_id,safe,object,allowed_machines,provider,ref\nbilling,S,O,10.0.0.1,ps,system=x;account=y\n"), existing)
	if res.Callers[0].Name != "billing-migrated" {
		t.Fatalf("name: %s", res.Callers[0].Name)
	}
}

func TestFragmentRoundTripsAndValidates(t *testing.T) {
	res := Build(mustParse(t, Template), nil)
	out, err := Fragment(res)
	if err != nil {
		t.Fatal(err)
	}
	var back struct {
		Callers  []config.Caller     `yaml:"callers"`
		Accounts []config.CCPAccount `yaml:"ccp_accounts"`
	}
	if err := yaml.Unmarshal(out, &back); err != nil {
		t.Fatal(err)
	}
	if len(back.Callers) != 2 || len(back.Accounts) != 1 {
		t.Fatalf("%+v", back)
	}
	if strings.Contains(string(out), "password") {
		t.Fatal("fragment must not mention secrets")
	}
}

func TestParseErrors(t *testing.T) {
	for name, csv := range map[string]string{
		"empty":         "",
		"header only":   "app_id,safe,object\n",
		"missing col":   "app_id,safe\na,b\n",
		"no usable row": "app_id,safe,object\n,,\nx,,\n",
	} {
		if _, _, err := Parse(strings.NewReader(csv)); err == nil {
			t.Errorf("%s: expected an error", name)
		}
	}
}

func TestParseToleratesBOMOrderAndExtraColumns(t *testing.T) {
	rows, fs, err := Parse(strings.NewReader("\xef\xbb\xbfobject,extra,SAFE,App_ID\nO,zz,S,a\n"))
	if err != nil || len(rows) != 1 || rows[0].AppID != "a" || rows[0].Safe != "S" {
		t.Fatalf("%v %+v", err, rows)
	}
	if len(fs) != 1 || fs[0].Level != "note" {
		t.Fatalf("findings: %+v", fs)
	}
}

func TestBadRefSyntaxIsReported(t *testing.T) {
	_, fs, err := Parse(strings.NewReader("app_id,safe,object,ref\na,S,O,garbage\n"))
	if err != nil {
		t.Fatal(err)
	}
	if len(fs) != 1 || fs[0].Level != "action" {
		t.Fatalf("findings: %+v", fs)
	}
}

func TestReportMentionsDecisions(t *testing.T) {
	res := Build(mustParse(t, Template+"web,S,O,,,,,,,,,,,\n"), nil)
	r := Report(res, 3)
	for _, want := range []string{"Needs a decision", "billing", "NOTHING (disabled)", "ccgateway check"} {
		if !strings.Contains(r, want) {
			t.Errorf("report lacks %q", want)
		}
	}
}

func TestOversizedInventoryIsAnErrorNotATruncation(t *testing.T) {
	big := "app_id,safe,object\n" + strings.Repeat("a,b,c\n", maxInventory/6+10)
	if _, _, err := Parse(strings.NewReader(big)); err == nil || !strings.Contains(err.Error(), "larger than") {
		t.Fatalf("want a too-large error, got %v", err)
	}
}

func TestVeryWideAllowedMachinesAreFlagged(t *testing.T) {
	for _, cidr := range []string{"0.0.0.0/0", "10.0.0.0/7", "::/0"} {
		res := Build(mustParse(t, "app_id,safe,object,allowed_machines,provider,ref\nweb,S,O,"+cidr+",p,title=x\n"), nil)
		if !hasFinding(res, "action", "almost everything") {
			t.Errorf("%s: expected a wide-range finding: %+v", cidr, res.Findings)
		}
	}
	res := Build(mustParse(t, "app_id,safe,object,allowed_machines,provider,ref\nweb,S,O,10.0.0.0/8,p,title=x\n"), nil)
	if hasFinding(res, "action", "almost everything") {
		t.Error("a /8 is wide but not flagged")
	}
}
