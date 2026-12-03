# Threat model

What the gateway protects, who it protects it from, and what it does not defend against. Read this before deploying it somewhere that matters, and with [the security model in the README](../README.md#security-model).

## What is being protected

| Asset | Where it lives |
|---|---|
| The credentials held in the Safes | In the Safes. The gateway reads them. |
| The gateway's own credentials to each Safe (API key, token, client secret) | In an environment variable or file the operator provides. Never in the config file, the console or the audit log. |
| Credentials in flight | In the gateway's memory only: a cached value, or the moment between reading a Safe and handing it to a caller or adding it to a request. |
| The audit log | A hash-chained file, optionally forwarded to syslog or a webhook. |
| The management console and API | The admin listener. |

The gateway never stores a secret. It refuses a literal secret in configuration. Cached values are held in memory and zeroed when dropped; they are never written to disk.

## Who might attack it

1. **A caller that is allowed some credentials and tries to get others.** A compromised or misbehaving application, agent or job.
2. **A party on the network that is not a caller.** It can reach the listeners, and may be able to forge a source address or a header.
3. **A destination (the API behind a connector).** It receives credentials, and it controls what it sends back.
4. **A party with the config files or the host.** An operator with too much access, or malware on the host.
5. **A party who steals a console credential** (the break-glass token, an OIDC session or an OAuth access token).

Not in scope: an attacker with full control of the gateway host or its process memory, a compromised Safe, and compromise of the identity provider that issues the tokens callers present. They can all hand out or read credentials regardless of anything the gateway does.

## Trust boundaries and what crosses them

```
caller ──(1)──► gateway ──(2)──► Safe
                   │
                   └────(3)────► destination API
operator/automation ──(4)──► console and management API
```

1. **Caller to gateway.** The gateway decides who the caller is (network address, client certificate, token, identity token) and whether it may have the credential. Default deny.
2. **Gateway to Safe.** TLS to the Safe, authenticated with the gateway's own credentials, paced by a rate budget.
3. **Gateway to destination.** TLS (plaintext only if a connector says so), with the credential added to the request.
4. **Operator to gateway.** TLS, with sign-in and scopes.

## Threats and what the gateway does about them

| Threat | Mitigation | Left over |
|---|---|---|
| A caller impersonates another caller | Every identifier on a caller must match (AND). `AppID` is only a label: pair it with an address, certificate or token. The client address is the TCP peer; `X-Forwarded-For` and the PROXY protocol count only from `trusted_proxies`. | A network that allows source-address spoofing, or a `trusted_proxies` entry that is too wide. |
| A caller learns which credentials exist | An unknown account and a forbidden one give the same `403`. Filters and ambiguity are only reported to a caller that may already use the account. | Timing differences are not hidden. |
| A caller asks too often, or a loop hammers the Safe | Per-caller and per-actor limits, a Safe rate budget shared across a fleet, honoring `Retry-After`, caching. | Limits are per instance share, not a global hard cap. |
| A removed or disabled caller keeps its access | Disabling or expiry drops its cached values and revokes revocable leases (15 s sweep for expiry). | A static secret the workload already copied cannot be recalled: rotate it in the Safe. |
| A credential leaks through the destination's response | Client-supplied auth headers are stripped, redirects are not followed, a response header carrying the credential is removed, and optionally the body is scrubbed. | A destination that transforms the credential before echoing it. |
| A connector is aimed at the gateway's own services or the cloud metadata endpoint | Loopback, link-local and metadata addresses are refused unless `allow_internal_upstream` is set. | The setting itself, if an operator turns it on. |
| A client uses the proxy to reach hosts it should not | Only hosts with a connector the caller may use are served; `CONNECT` is refused unless `proxy.mitm` is configured, and then only for those hosts, with a name-constrained CA. | The CA key: whoever holds it can issue for the permitted names. |
| A secret ends up in a log, metric or the audit trail | None of them carry values. Errors name a field, never a value. The audit log records the verified actor and, separately, what the client claimed. | A destination or Safe that puts a secret in its own error text is not controlled here. |
| Someone edits the audit log | The log is hash-chained and `-verify-audit` detects edits and truncation; records can be sent off-host. | A host-level attacker can delete the file; each replica keeps its own chain. |
| A stolen console credential | Sign-in via OIDC (PKCE), a break-glass token with lockout, or JWT access tokens with scopes; writes can be switched off (`read_only`). | A stolen token works until it expires: tokens cannot be revoked at the gateway. |
| A malformed request crashes or exhausts the gateway | Strict parsing, size limits, and fuzzing of the parsers (CI). Go's regular expression engine runs in linear time. | Not audited by a third party. |
| A mistyped or removed setting silently weakens a rule | Unknown settings stop the gateway at startup and are named. | A setting that is valid but wrong. |
| An outage makes applications fail | Caching, and the opt-in `stale_if_error`. | `stale_if_error` can serve a value that has since been rotated. |

## Residual risks to decide on

- **Caching Password Safe.** A cached or stale password can be dead after a rotation. It is off by default; only cache what is not rotated faster than the cache lifetime.
- **Approvals are in memory on one instance.** They are not available in the Kubernetes chart's read-only console, and a restart forgets them (it fails closed).
- **No process-level identity.** The gateway identifies a caller by address, certificate or token, not by attesting the calling process. Anything on a host that a caller's address or token belongs to can use that caller's access.
- **Not run against live tenants.** See [verification.md](verification.md) for what has and has not been checked.

## Reporting a problem

See [SECURITY.md](../SECURITY.md).
