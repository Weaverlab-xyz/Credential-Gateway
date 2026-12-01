package e2e

import (
	"net/http"
	"os"
	"strings"
	"testing"
)

func TestCCPAuditRecordsTheActorAndWhatTheAgentSaid(t *testing.T) {
	rg := setup(t)
	rg.cfg.AuditHeaders = []string{"X-Agent-Id"} // the handler reads the config on every request
	req, _ := http.NewRequest("GET", rg.ccp.URL+"/AIMWebService/api/Accounts?AppID=billing&Safe=Prod&Object=db&Reason=nightly+reconcile", nil)
	req.Header.Set("X-Agent-Id", "planner-3")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("status %d", resp.StatusCode)
	}
	b, _ := os.ReadFile(rg.log)
	log := string(b)
	for _, want := range []string{`"actor":{"via":["app_id","cidr"]}`, `"Reason":"nightly reconcile"`, `"X-Agent-Id":"planner-3"`} {
		if !strings.Contains(log, want) {
			t.Fatalf("audit log missing %s:\n%s", want, log)
		}
	}
}
