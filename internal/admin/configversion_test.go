package admin_test

import (
	"bytes"
	"encoding/json"
	"net/http"
	"testing"
)

// putWithVersion saves the sections, naming the version the change was made from ("" = no If-Match).
func (e *env) putWithVersion(version string, body any) (int, map[string]any) {
	b, _ := json.Marshal(body)
	req, _ := http.NewRequest("PUT", e.srv.URL+"/api/config", bytes.NewReader(b))
	req.Header.Set("X-Requested-With", "ccgw")
	if version != "" {
		req.Header.Set("If-Match", version)
	}
	resp, err := e.client.Do(req)
	if err != nil {
		panic(err)
	}
	defer resp.Body.Close()
	var m map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&m)
	return resp.StatusCode, m
}

// Two admins start from the same version. The second save must not undo the first admin's change.
func TestStaleConfigSaveIsRefused(t *testing.T) {
	e := setup(t)
	e.login(t)
	_, st := e.do("GET", "/api/state", nil, false)
	v0, _ := st["config_version"].(string)
	if v0 == "" {
		t.Fatal("the state must carry a config_version")
	}
	sections := func(callerNames ...string) map[string]any {
		var callers []map[string]any
		for _, n := range callerNames {
			callers = append(callers, map[string]any{"name": n, "cidrs": []string{"10.0.0.0/8"}})
		}
		return map[string]any{"providers": st["providers"], "callers": callers, "ccp_accounts": []any{}}
	}

	// admin A saves from v0
	c, m := e.putWithVersion(v0, sections("a"))
	if c != 200 {
		t.Fatalf("a save from the current version: %d %v", c, m)
	}
	v1, _ := m["config_version"].(string)
	if v1 == "" || v1 == v0 {
		t.Fatalf("a save must return the new version: %q (was %q)", v1, v0)
	}
	_, st2 := e.do("GET", "/api/state", nil, false)
	if st2["config_version"] != v1 {
		t.Fatalf("state and save must agree on the version: %v vs %v", st2["config_version"], v1)
	}

	// admin B, still on v0, saves something else: refused, and A's change stands
	c, m = e.putWithVersion(v0, sections("b"))
	if c != 409 {
		t.Fatalf("a stale save must be refused with 409, got %d %v", c, m)
	}
	_, st3 := e.do("GET", "/api/state", nil, false)
	cs, _ := st3["callers"].([]any)
	if len(cs) != 1 || cs[0].(map[string]any)["name"] != "a" {
		t.Fatalf("the refused save must change nothing: %v", cs)
	}

	// from the current version it works; with no If-Match the save is applied as sent
	if c, m = e.putWithVersion(v1, sections("a", "c")); c != 200 {
		t.Fatalf("%d %v", c, m)
	}
	if c, _ = e.putWithVersion("", sections("d")); c != 200 {
		t.Fatalf("a save without If-Match: %d", c)
	}
}
