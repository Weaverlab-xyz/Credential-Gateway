package connector

import (
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"testing"
)

// FuzzTemplateInject: a hostile or malformed template in a connector file must
// be rejected at load time or fail cleanly at inject time, never panic.
func FuzzTemplateInject(f *testing.F) {
	for _, s := range []string{"{{.password}}", "Token {{.password}}", "{{.nope}}", "{{", "{{range .}}x{{end}}", "{{printf \"%s\" .password}}", ""} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, tpl string) {
		dir := t.TempDir()
		y := "name: f\nmatch: {host: x.test}\nprovider: p\ninject:\n  type: template\n  header: X-Auth\n  template: " + strconv.Quote(tpl) + "\n"
		if err := os.WriteFile(filepath.Join(dir, "f.yaml"), []byte(y), 0o600); err != nil {
			t.Fatal(err)
		}
		set, err := Load(dir)
		if err != nil || len(set.All()) != 1 {
			return
		}
		req, _ := http.NewRequest("GET", "http://x.test/", nil)
		_ = set.All()[0].Apply(req, map[string]string{"password": "pw", "username": "u"})
	})
}
