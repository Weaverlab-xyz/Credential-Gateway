package config

import (
	"testing"

	"gopkg.in/yaml.v3"
)

// FuzzMergeSections: whatever file is on disk, merging console edits into it
// must never panic, and any success must still be valid YAML.
func FuzzMergeSections(f *testing.F) {
	f.Add([]byte(sample))
	f.Add([]byte(""))
	f.Add([]byte("providers: []\ncallers: 5\n"))
	f.Add([]byte("# only a comment\n"))
	f.Add([]byte("providers:\n  - name: a\n    type: x\n  - name: a\n"))
	var cfg Config
	if err := yaml.Unmarshal([]byte(sample), &cfg); err != nil {
		f.Fatal(err)
	}
	f.Fuzz(func(t *testing.T, prev []byte) {
		out, err := MergeSections(prev, &cfg)
		if err != nil {
			return
		}
		var any_ any
		if err := yaml.Unmarshal(out, &any_); err != nil {
			t.Fatalf("merge produced invalid YAML: %v\n%s", err, out)
		}
	})
}

// FuzzValidateCIDR: arbitrary caller strings must never panic Validate.
func FuzzValidateCIDR(f *testing.F) {
	for _, s := range []string{"10.0.0.0/8", "::1/128", "", "999.1.1.1/33", "a/b", "10.0.0.1"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		c := &Config{Callers: []Caller{{Name: "x", CIDRs: []string{s}}}}
		_ = c.Validate()
	})
}
