# Security Policy

This project hands out credentials, so we treat security reports seriously.

## Reporting a vulnerability

**Please do not open a public issue.** Use GitHub's private reporting:
**Security → Report a vulnerability** on this repository
(<https://github.com/Weaverlab-xyz/Credential-Gateway/security/advisories/new>).

Include what you found, how to reproduce it, and the version or commit. We aim to acknowledge reports within 3 business days
and to share a fix or mitigation plan within 30 days. We will credit you in the advisory unless you prefer otherwise.

## Supported versions

Only the latest release (and `main`) receives security fixes.

## Scope and design notes

Reports are especially welcome for: authentication or authorization bypass on the CCP endpoint, proxy or admin console; secret
leakage (logs, audit trail, console, error messages); credential injection into an unintended destination; TLS interception
issues (CONNECT/`proxy.mitm`); and configuration handling that could store or expose secrets.

The gateway is designed to **store no secrets**: safe credentials are referenced by environment variable or file, and the console rejects
literal values. A way to make it persist or print a secret is a vulnerability.

Not in scope: problems that need an attacker who already controls the gateway host, the config file, or the CA key.
