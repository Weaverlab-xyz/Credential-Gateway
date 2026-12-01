//go:build !windows

package main

import (
	"fmt"
	"os"
)

func isWindowsService() bool { return false }

func runAsService(string) error {
	return fmt.Errorf("the Windows service is only supported on Windows")
}

// serviceCommand explains the Linux equivalent instead of failing obscurely.
func serviceCommand([]string) {
	fmt.Fprintln(os.Stderr, "`ccgateway service` manages the Windows service and is only available on Windows.")
	fmt.Fprintln(os.Stderr, "On Linux, install deploy/systemd/ccgateway.service (see docs/deployment.md) and use systemctl.")
	os.Exit(2)
}
