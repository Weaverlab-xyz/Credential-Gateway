# Credential Gateway

[![CI](https://github.com/Weaverlab-xyz/Credential-Gateway/actions/workflows/ci.yml/badge.svg)](https://github.com/Weaverlab-xyz/Credential-Gateway/actions/workflows/ci.yml)

A gateway that lets applications, automation and AI agents use BeyondTrust-managed credentials without holding them. It is
a CCP-compatible credential service and a credential-injecting proxy in front of BeyondTrust **Password Safe**, **Secrets Safe**
and **Workload Credentials**, in the spirit of the Idira/CyberArk CCP and its connector marketplace, but aimed at non-human identities
rather than only credential rotation.

Two front-ends share one core:

| Front-end | What applications do |
|---|---|
| **CCP-compatible API** `GET /AIMWebService/api/Accounts?AppID=&Safe=&Object=` | Applications already written for a CCP keep their code and point at the gateway. |
| **Injecting forward proxy** | Applications send ordinary proxy requests; the gateway fetches the secret and adds it to the request (basic, bearer, header, query, template) and forwards it over HTTPS. The application never sees the credential. |

Back-ends (Safes), chosen per connector or account, any number of each:

- `workloadcreds`: Workload Credentials, static and dynamic secrets with lease caching and revocation. The best fit for non-human credentials.
- `passwordsafe`: managed accounts (request, credential, **always** check-in).
- `secretssafe`: credential, text and file secrets.

Adding an application is a connector file (or a form in the console), with no code. Adding a Safe type is a package implementing `provider.Provider`.

## What it gives you

- **Credentials the application never holds.** Through the proxy a workload calls an API and never holds the key. Where it must receive a credential, CCP delivers it just in time, short-lived and logged.
- **A URL for clients that cannot use a proxy.** A reverse-proxy listener fronts a bearer-token API or MCP server: the client calls the gateway with its own identity and the gateway adds the upstream's token from a Safe. → [reverse-proxy.md](docs/reverse-proxy.md) MCP clients can sign in with OIDC ([guide](docs/mcp-oidc.md)). Workloads with SPIFFE SVIDs can be callers by SPIFFE ID ([guide](docs/spiffe.md)).
- **Strong caller identity.** Network range, client certificate (name, DNS or SPIFFE ID), shared token, and identity tokens from Kubernetes, cloud VMs and CI; every identifier you set must match. Default deny. → [caller-identity.md](docs/caller-identity.md)
- **Control over agents and jobs.** Limits per caller and per agent run, time-boxed access, a kill switch that also takes back cached secrets and leases, and human approval for sensitive credentials. → [agents.md](docs/agents.md), [limits.md](docs/limits.md), [approvals.md](docs/approvals.md)
- **Attribution.** Every audit record names the verified actor and, separately, what the client claimed; request and trace IDs follow the request to the destination; records can be forwarded to a SIEM. → [audit-sinks.md](docs/audit-sinks.md)
- **Protection for the Safes.** Caching with change-marker revalidation, a per-Safe rate budget split across a fleet, and 429 handling that honors `Retry-After`. → [caching.md](docs/caching.md), [operations.md](docs/operations.md)
- **Safe by construction.** The gateway never stores a secret (credentials are environment-variable or file references); connectors cannot be pointed at loopback or cloud-metadata addresses; an API's echo of a credential is removed from responses. → [routing-and-safety.md](docs/routing-and-safety.md)
- **Operable.** A web console, a management API with a Swagger UI and OAuth 2.0 access, a Helm chart, Windows service and systemd unit, probes and metrics.

## Quick start (about five minutes)

You need the `ccgateway` binary (build it with `go build -o ccgateway ./cmd/ccgateway`, Go 1.27 or newer) and, for step 5, an account on
one of the Safes (Workload Credentials, Password Safe or Secrets Safe).

**Windows (PowerShell)**

```powershell
.\ccgateway.exe init                                   # 1. creates .\ccgateway-config with a config, token and certificate
.\ccgateway.exe -config .\ccgateway-config\config.yaml # 2. start it (leave this window open)
# 3. open https://localhost:9443  (accept the self-signed certificate warning)
Get-Content .\ccgateway-config\admin.token             # 4. the console password
```

**Linux / macOS**

```bash
./ccgateway init                                       # 1. creates ./ccgateway-config with a config, token and certificate
./ccgateway -config ./ccgateway-config/config.yaml &   # 2. start it
# 3. open https://localhost:9443  (accept the self-signed certificate warning)
cat ./ccgateway-config/admin.token                     # 4. the console password
```

5. In the console, follow the **Get started** checklist: connect a Safe, allow a caller, connect an application, try it. The console
   builds the exact command to test with. Nothing needs hand-editing, and you never type a secret into it.

Other commands: `ccgateway check` (says whether a config would start and each Safe is reachable, reading no secret; `-offline` skips the Safes), `ccgateway version`, `ccgateway -verify-audit audit.jsonl`, `ccgateway gen-ca` (HTTPS interception), `ccgateway gen-token` (a shared token for a caller), `ccgateway service ...` (Windows).

## Documentation

| I want to... | Read |
|---|---|
| Get going | [getting-started.md](docs/getting-started.md), then [admin-guide.md](docs/admin-guide.md) (the console), [entitle.md](docs/entitle.md) (let Entitle grant console roles) |
| Move off CyberArk CCP | [migrating-from-cyberark-ccp.md](docs/migrating-from-cyberark-ccp.md) (guide and `ccgateway migrate`) |
| Connect an application | [integrations/](integrations/README.md) (ready-made setups), [routing-and-safety.md](docs/routing-and-safety.md) |
| Decide who may call, and for how long | [caller-identity.md](docs/caller-identity.md), [approvals.md](docs/approvals.md), [limits.md](docs/limits.md) |
| Use it for AI agents and other non-human identities | [agents.md](docs/agents.md) |
| Run it | [deployment.md](docs/deployment.md) (Linux, Windows, container), [kubernetes.md](docs/kubernetes.md), [operations.md](docs/operations.md), [caching.md](docs/caching.md) |
| Plan for post-quantum cryptography | [post-quantum.md](docs/post-quantum.md) |
| Watch and audit it | [operations.md](docs/operations.md) (probes, metrics, tracing), [audit-sinks.md](docs/audit-sinks.md) |
| Automate it | [management-api.md](docs/management-api.md) (OpenAPI, Swagger UI, OAuth 2.0) |
| Understand the risks, and what has been verified | [threat-model.md](docs/threat-model.md), [verification.md](docs/verification.md) |
| Release or publish it | [releasing.md](docs/releasing.md), [public-release-checklist.md](docs/public-release-checklist.md) |
| Report a vulnerability or contribute | [SECURITY.md](SECURITY.md), [CONTRIBUTING.md](CONTRIBUTING.md) |

## Security model

- **Default deny.** No matching connector or account, or a caller that is not permitted, gives 403, and the two cases are indistinguishable to the caller.
- **Callers.** Every identifier configured on a caller must match (AND). `AppID` is a label, not a secret: pair it with something stronger. The client address is the TCP peer; `X-Forwarded-For` and the PROXY protocol count only from `trusted_proxies`. A caller can be disabled or time-boxed. See [caller-identity.md](docs/caller-identity.md).
- **Proxy.** Client-supplied `Authorization` and `Proxy-Authorization` are stripped before injection; redirects are not followed, so a credential never follows a redirect to another host; `CONNECT` is refused unless `proxy.mitm` is configured (then only for hosts with a connector the caller may use, with a per-host certificate from a customer-supplied, name-constrained CA); a plaintext destination needs `allow_plaintext: true`; loopback, link-local and cloud-metadata destinations need `allow_internal_upstream: true`.
- **Strict configuration.** An unknown or misspelled setting in `config.yaml` or a connector file stops the gateway at startup (and a reload is refused), naming the field, so a restriction is never silently dropped.
- **Secrets** live only in memory, are cleared after use (best effort: Go strings cannot be overwritten in place), and never appear in logs, metrics or the audit trail. A Password Safe hold is released right after the read; failures release it too. The gateway refuses a literal secret in configuration.
- **Caching** is per Safe (`cache_ttl`, default off). Leave Password Safe uncached unless rotation on check-in is not in play.
- **Audit** is hash-chained JSON lines; `-verify-audit` detects edits and truncation. Each record names the verified actor and the request ID.
- **Management.** The console and API are served on the admin listener, with TLS. Sign in with an OIDC provider (authorization code with PKCE), a break-glass token, or an OAuth 2.0 access token with scopes for the API.

## Status and known limits

The gateway has been tested thoroughly against **mock Safes and local test identity providers**, on Linux and Windows, in a kind cluster, and in CI (including real systemd and Windows-service tests). It has **not** been run against live BeyondTrust tenants, a real cloud or cluster identity issuer, a real SIEM, or a browser sign-in through an actual identity provider. Catalog entries marked *from-docs* were written from public documentation and have not been run.

Things to know before relying on it:

- **Built-in approvals are single-instance** and need a writable console, so they are not available in the Kubernetes chart (whose console is read-only), and a restart forgets them (it fails closed). Approvals held in ServiceNow have neither limit. See [approvals.md](docs/approvals.md).
- **Taking back access has limits.** Disabling a caller drops cached values and revokes revocable leases; it cannot recall a static secret a workload already copied (rotate it in the Safe) or a lease the destination cannot revoke (AWS STS credentials expire on their own).
- **Response-body scrubbing buffers the response**, so it is not for streaming APIs. It catches a credential echoed as sent, not one the destination transforms.
- **The audit log**: syslog over TCP gives no delivery acknowledgement; each process (each replica) keeps its own hash chain. See [audit-sinks.md](docs/audit-sinks.md).
- **The management API** accepts JWT access tokens only (no opaque tokens), a token cannot be revoked at the gateway before it expires, and Safes, callers and CCP accounts are saved together. Settings that live only in `config.yaml` (listeners, TLS files, `trusted_proxies`) are not editable through it.
- **Not built, and out of scope:** AWS request signing and OAuth token exchange toward the destination, delegation tokens, HMAC signing, mutual TLS to the destination, user-interactive OAuth flows, a protocol proxy for databases or SSH, and any MCP-specific features.
- If a Password Safe check-in fails after a successful read, the request fails (fail closed).

## Support and status of the project

This is an open-source project released under the [Apache License 2.0](LICENSE). Unless stated otherwise it is **not** an officially
supported BeyondTrust product: use GitHub issues for bugs and questions and read [SECURITY.md](SECURITY.md) to report vulnerabilities.
See [CONTRIBUTING.md](CONTRIBUTING.md) to get involved.
