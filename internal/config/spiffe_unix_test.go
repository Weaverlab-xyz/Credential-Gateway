//go:build !windows

package config

import "testing"

// The Workload API is normally a unix socket, which go-spiffe accepts on Linux and macOS only (on Windows it
// takes tcp:// and npipe: addresses), so the gateway's validation follows the platform it runs on.
func TestUnixWorkloadAPIAddress(t *testing.T) {
	if err := validate(Config{Spiffe: &SpiffeConfig{WorkloadAPI: "unix:///run/spire/agent.sock"}}); err != nil {
		t.Fatal(err)
	}
	if err := validate(Config{Spiffe: &SpiffeConfig{WorkloadAPI: "unix://relative/agent.sock?x=1"}}); err == nil {
		t.Fatal("a malformed unix address was accepted")
	}
}
