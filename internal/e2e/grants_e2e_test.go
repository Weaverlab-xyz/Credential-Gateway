package e2e

import (
	"net/http"
	"os"
	"strings"
	"testing"
)

// The kill switch: flipping a caller to disabled stops it at once; the client sees the usual 403 and
// the audit log says why.
func TestDisablingACallerStopsItAtOnceAndTheAuditLogSaysWhy(t *testing.T) {
	rg := setup(t)
	get := func() int {
		resp, err := http.Get(rg.ccp.URL + "/AIMWebService/api/Accounts?AppID=billing&Safe=Prod&Object=db")
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	if got := get(); got != 200 {
		t.Fatalf("before: %d", got)
	}
	for i := range rg.cfg.Callers {
		if rg.cfg.Callers[i].Name == "billing-app" {
			rg.cfg.Callers[i].Disabled = true
		}
	}
	if got := get(); got != http.StatusForbidden {
		t.Fatalf("a disabled caller must get the same 403 as any refusal, got %d", got)
	}
	b, _ := os.ReadFile(rg.log)
	if !strings.Contains(string(b), "caller billing-app is disabled") {
		t.Fatalf("the audit log should say why:\n%s", b)
	}
	for i := range rg.cfg.Callers {
		rg.cfg.Callers[i].Disabled = false
	}
	if got := get(); got != 200 {
		t.Fatalf("after re-enabling: %d", got)
	}
}
