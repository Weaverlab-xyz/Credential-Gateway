package identity

import (
	"io"
	"os"
	"strings"

	"github.com/Weaverlab-xyz/Credential-Gateway/internal/config"
)

const maxTokenFile = 64 << 10

// loadTokens returns the caller's current shared secrets. The env var may hold several, separated
// by commas or spaces; a file holds one per line (blank lines and lines starting with # are
// ignored). Several values at once let a secret be rotated: add the new one, move applications over,
// remove the old one.
func loadTokens(c *config.Caller) []string {
	var raw string
	switch {
	case c.TokenEnv != "":
		raw = os.Getenv(c.TokenEnv)
	case c.TokenFile != "":
		f, err := os.Open(c.TokenFile) //nolint:gosec // operator-supplied path
		if err != nil {
			return nil
		}
		defer f.Close()
		b, err := io.ReadAll(io.LimitReader(f, maxTokenFile))
		if err != nil {
			return nil
		}
		raw = string(b)
	}
	var out []string
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if c.TokenEnv != "" {
			out = append(out, strings.FieldsFunc(line, func(r rune) bool { return r == ',' || r == ' ' })...)
		} else {
			out = append(out, line)
		}
	}
	return out
}
