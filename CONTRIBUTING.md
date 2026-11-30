# Contributing

Thanks for helping improve the Credential Gateway.

## Ground rules
- **Never commit secrets**, tenant URLs, tokens or customer data. CI scans for them.
- Security-sensitive behaviour has tests; keep it that way. Changes to caller matching, injection, the proxy, CONNECT interception, the
  admin console or audit logging need a test that fails without the change.
- The gateway must keep storing **no secrets** and must never log secret values.

## Development
```
go build ./...
go vet ./...
gofmt -l .            # must print nothing
go test -race ./...   # needs a C compiler on Windows; CI runs it on Linux
```
Go version: see `go.mod`.

## Pull requests
1. Fork and branch from `main`; keep PRs focused (one concern each).
2. Describe what and why, and anything a reviewer should look at closely.
3. CI must be green. Live-tenant checks are manual; say in the PR what you did or did not verify live.

## Adding a safe (provider)
Implement `provider.Provider` (and optionally `provider.Pinger`), register it in `init()`, add a schema entry in `internal/admin/schema.go`,
tests against a mock server, and documentation in `docs/admin-guide.md`.

By contributing you agree your contribution is licensed under the Apache License 2.0.
