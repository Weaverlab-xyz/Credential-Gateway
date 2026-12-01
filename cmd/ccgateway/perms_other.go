//go:build !unix

package main

import "github.com/Weaverlab-xyz/Credential-Gateway/internal/config"

// warnInsecureFiles is a no-op on Windows, where access is controlled by NTFS
// ACLs rather than mode bits. The admin guide shows how to restrict secret files
// to the service account with icacls.
func warnInsecureFiles(*config.Config) {}
