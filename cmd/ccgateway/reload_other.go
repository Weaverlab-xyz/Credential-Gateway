//go:build !unix

package main

import (
	"context"

	"github.com/Weaverlab-xyz/Credential-Gateway/internal/app"
)

// watchReload is a no-op where there is no SIGHUP (Windows). Use the admin
// console, which applies changes immediately, or restart the service.
func watchReload(context.Context, *app.App) {}
