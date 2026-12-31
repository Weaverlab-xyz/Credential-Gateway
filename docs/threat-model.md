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

The gateway never stores a secret. It refuses a literal secret in configuration. Cached values are held in memory and never written to disk. When one is dropped the gateway clears its own references and copies, but Go strings cannot be overwritten in place, so this is best-effort: a memory dump or swap file could still hold a value until the runtime reuses that memory. Keep the host's swap encrypted or off.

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
| A credential leaks through the destination's response | Client-supplied `Authorization` and `Proxy-Authorization` and the header the connector injects are stripped (other headers that can carry a credential, such as `Cookie` or `X-Api-Key`, pass through unless the connector lists them in `request_headers.remove`), redirects are not followed, a response header carrying the credential is removed, and optionally the body is scrubbed. | A destination that transforms the credential before echoing it. |
| A connector is aimed at the gateway's own services or the cloud metadata endpoint | Loopback, link-local and metadata addresses are refused unless `allow_internal_upstream` is set. | The setting itself, if an operator turns it on. |
| A client uses the proxy to reach hosts it should not | Only hosts with a connector the caller may use are served; `CONNECT` is refused unless `proxy.mitm` is configured, and then only for those hosts, with a name-constrained CA. | The CA key: whoever holds it can issue for the permitted names. A CA generated by `ccgateway gen-ca` is limited to the domains (and, if listed, addresses) you give it, and cannot issue for any other IP address, e-mail address or URI. A CA you bring yourself is accepted without constraints, but the gateway logs a warning at start: give it name constraints. |
| A secret ends up in a log, metric or the audit trail | None of them carry values. Errors name a field, never a value. The audit log records the verified actor and, separately, what the client claimed. | A destination or Safe that puts a secret in its own error text is not controlled here. |
| Someone edits the audit log | The log is hash-chained and `-verify-audit` detects a record that was edited, removed or reordered; records can be sent off-host. | Nothing signs the chain: someone who can write the file can recompute all of it, cut records off its end, or delete it (a new file starts again at the beginning, and an empty file verifies). The copy forwarded to a sink, kept off the host, is what detects that. Each replica keeps its own chain. |
| A stolen console credential | Sign-in via OIDC (PKCE) with roles from group claims (reader, approver, administrator), a break-glass token with lockout and a one-hour session, or JWT access tokens with scopes; writes can be switched off (`read_only`). | A stolen token works until it expires: tokens cannot be revoked at the gateway. A person removed from an IdP group keeps their console session until `session_ttl` ends. A reader sees all callers' identifiers and the audit log. |
| The Entitle adapter credential is stolen | It can assign console roles, so it is separate from the console token (the gateway refuses the same value), can be limited with `roles` to leave out administrator, is a reference never stored in config, and every call is audited and counts toward lockout. A revoke ends the person's sessions. | Whoever holds it can make anyone a reader or approver (and an administrator unless excluded) until it is rotated. Assignments are on one instance's disk. |
| A forged or stale SVID is presented as a SPIFFE caller | A JWT-SVID is checked against the trust domain's bundle (signature, expiry, audience, trust domain); an X.509-SVID is checked against its own trust domain's bundle, must not be a CA, and cannot claim another domain's ID. Bundles refresh on SPIRE's schedule, the last good one is kept if the endpoint fails, and a trust domain whose bundle is older than `max_stale` (24h by default) is no longer trusted. See [spiffe.md](spiffe.md). | An SVID stays valid until it expires (SPIRE's lifetimes are short, an hour by default); revoking a registration entry does not end one already issued. Suspend the caller to cut it off at once. |
| The gateway's own SVID or bundles are tampered with, or a listener serves without an identity | With `spiffe.workload_api` the SVID and bundles come only from the agent's socket (a local, permissioned endpoint; the key stays in memory and is never written or logged). A `tls_spiffe` listener fails the TLS handshake and `/readyz` reports not ready until the first SVID arrives, and it stops presenting an SVID after that SVID's own expiry. Callers are verified against their own trust domain's bundle. See [spiffe.md](spiffe.md). | Anything that can read the agent socket as the gateway's identity can fetch the same SVID: protect the socket (CSI driver or a restricted hostPath). A bundle the agent hands out is trusted as given, so a compromised agent or SPIRE server can mint callers. While the agent is down the gateway keeps its last SVID and bundles until the SVID expires. |
| The reverse-proxy listener is used to reach something it should not | It is default deny: a request must match an exposed connector and one of its callers, the upstream host comes only from the connector (never the client), the path is matched on segment boundaries with dot segments refused and must stay inside the connector's `path_prefix`, a browser `Origin` is refused unless listed, and every refusal is the same `403` (except on a connector that opts in to OIDC discovery, where a client with no valid token gets a `401` that names the issuer and metadata URL; see [mcp-oidc.md](mcp-oidc.md)). The client's own `Authorization` is replaced, never forwarded. | A caller allowed on a connector can use everything its token can do upstream (the gateway does not read MCP messages or limit tools). A stream is authorized when it starts, so a revoke ends it but a stolen client token works until revoked. |
| A malformed request crashes or exhausts the gateway | Strict parsing, size limits, and fuzzing of the parsers (CI). Go's regular expression engine runs in linear time. | Not audited by a third party. |
| A mistyped or removed setting silently weakens a rule | Unknown settings stop the gateway at startup and are named. | A setting that is valid but wrong. |
| An outage makes applications fail | Caching, and the opt-in `stale_if_error`. | `stale_if_error` can serve a value that has since been rotated. |

## Residual risks to decide on

- **Caching Password Safe.** A cached or stale password can be dead after a rotation. It is off by default; only cache what is not rotated faster than the cache lifetime.
- **Built-in approvals are in memory on one instance.** They are not available in the Kubernetes chart's read-only console, and a restart forgets them (it fails closed). An external approver keeps the state in the ticket system; the gateway refuses the request if that system cannot be asked, and the people who can approve there decide who gets a credential.
- **No process-level identity.** The gateway identifies a caller by address, certificate or token, not by attesting the calling process. Anything on a host that a caller's address or token belongs to can use that caller's access.
- **Not run against live tenants.** See [verification.md](verification.md) for what has and has not been checked.

## Reporting a problem

See [SECURITY.md](../SECURITY.md).
