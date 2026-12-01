// Package version reports the build identity shown by `ccgateway version` and
// in the console. Release builds set Version with:
//
//	go build -ldflags "-X github.com/Weaverlab-xyz/Credential-Gateway/internal/version.Version=1.2.3"
package version

import (
	"fmt"
	"runtime"
	"runtime/debug"
)

// Version is overridden at build time; "dev" means an unversioned local build.
var Version = "dev"

// Info returns e.g. "dev (3f2a9c1) windows/amd64 go1.27.4".
func Info() string {
	commit := "unknown"
	if bi, ok := debug.ReadBuildInfo(); ok {
		for _, s := range bi.Settings {
			if s.Key == "vcs.revision" && len(s.Value) >= 7 {
				commit = s.Value[:7]
			}
		}
	}
	return fmt.Sprintf("%s (%s) %s/%s %s", Version, commit, runtime.GOOS, runtime.GOARCH, runtime.Version())
}
