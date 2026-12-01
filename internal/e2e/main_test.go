package e2e

import (
	"os"
	"testing"
)

// TestMain removes the binary the tests built once and shared.
func TestMain(m *testing.M) {
	code := m.Run()
	if builtDir != "" {
		_ = os.RemoveAll(builtDir)
	}
	os.Exit(code)
}
