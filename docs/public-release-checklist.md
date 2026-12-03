# Going public: checklist

Several protections are only available once the repository is public (or on a paid plan), so they cannot be switched on or tested while it is private. Work through this in order.

## Already in the repository

- [x] Apache-2.0 license, `SECURITY.md`, `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, issue and PR templates
- [x] CI: tests (Linux, Windows), lint, govulncheck, secret scan over full history, cross-platform builds, container build, real systemd and Windows-service smoke tests, Helm and kind end-to-end tests, fuzzing
- [x] Dependabot for Go modules and GitHub Actions; every action pinned by commit SHA
- [x] Signed releases (cosign keyless): binaries, image, Helm chart. See [releasing.md](releasing.md)
- [x] Repository content and git history scanned: no tenant names, hostnames, e-mail addresses or credentials

## Before flipping the visibility

- [ ] Run the `release` workflow by hand on `main` (dry run) and confirm every build succeeds.
- [ ] Verify against a real Password Safe, Secrets Safe and Workload Credentials tenant by working through [verification.md](verification.md), and record each result in its status table. The integrations marked "from-docs" are unverified until someone runs them.
- [ ] Re-read the README and getting-started guide as a stranger would; check every link.
- [ ] Decide the support statement in `README.md` ("Support and status") and the owner for security reports.

## Immediately after

Settings → Code security:
- [ ] Private vulnerability reporting: **on** (the link in `SECURITY.md` depends on it)
- [ ] Secret scanning and push protection: **on**
- [ ] Dependabot alerts and security updates: **on**
- [ ] Code scanning: the CodeQL workflow starts running automatically once the repository is public; check its first run

Settings → Branches (a ruleset on `main`):
- [ ] Require a pull request before merging, and linear history
- [ ] Require status checks: Test (ubuntu-latest), Test (windows-latest), Lint, Dependency vulnerabilities, Secret scan, lint-and-render, kind-e2e
- [ ] Block force pushes and deletion; require conversation resolution
- [ ] Settings → General: automatically delete head branches

Packages:
- [ ] Make the image and chart packages public (Package settings → Change visibility)
- [ ] Cut the first release (`v26.0.0`) and run through the verification steps in [releasing.md](releasing.md) from a clean machine
