# Credential Gateway

[![CI](https://github.com/Weaverlab-xyz/Credential-Gateway/actions/workflows/ci.yml/badge.svg)](https://github.com/Weaverlab-xyz/Credential-Gateway/actions/workflows/ci.yml)

A safe-agnostic gateway that gives downstream applications plug-and-play access to
BeyondTrust-managed credentials, similar in spirit to Idira/CyberArk CCP and its connector
marketplace, but not limited to credential rotation.

Two front-ends share one core:

| Front-end | What apps do |
|---|---|
| **CCP-compatible API** `GET /AIMWebService/api/Accounts?AppID=&Safe=&Object=` | Existing CCP-integrated apps keep their code and point at the gateway. |
| **Injecting forward proxy** | Apps send plain `http://` proxy requests; the gateway fetches the secret and injects it (basic, bearer, header, query, template), then forwards to the upstream, over HTTPS by default. No app change beyond a proxy setting. |

Back-ends (providers), selectable per connector/account, any number of instances:

- `workloadcreds`: BeyondTrust Workload Credentials: static secrets and dynamic secrets with lease caching/revocation. Best fit for non-human credentials.
- `passwordsafe`: managed accounts (request, credential, **always** check-in).
- `secretssafe`: Secrets Safe credential, text and file secrets.

Adding a downstream app is a connector YAML file in `connectors/`, with no code. Adding a safe is a
package implementing `provider.Provider`.

## Caching

Off by default, and set per Safe with per-connector overrides: a TTL, background refresh-ahead, and a **conditional refresh** that asks the Safe whether a secret *changed* (Password Safe `LastChangeDate`, Secrets Safe `SecretValueModifiedOn`, Workload Credentials `version`) instead of reading it again. It keeps busy applications under the Safes' rate limits. Values are memory-only and never in the console listing; saving a config keeps the cache warm. See [docs/caching.md](docs/caching.md).

## Running several instances

For Kubernetes or a load-balanced pair: a per-Safe **rate-limit budget** split across the fleet (weighted by real API calls), a **429 cooldown** that honors `Retry-After` with jitter and answers clients `503` + `Retry-After`, probes and Prometheus **metrics** on an ops listener, JSON logs, audit to stdout, **automatic config reload** when the file changes, a graceful drain on shutdown, and a **read-only console** for declaratively managed config. See [docs/operations.md](docs/operations.md). The audit log can be forwarded to a SIEM or syslog collector: [docs/audit-sinks.md](docs/audit-sinks.md).

On Kubernetes, use the Helm chart in [deploy/helm/credential-gateway](deploy/helm/credential-gateway): independent replicas, rolling restarts with no dropped requests, autoscaling, a PodDisruptionBudget, NetworkPolicy and config from a ConfigMap. See [docs/kubernetes.md](docs/kubernetes.md). For AI agents and other non-human identities (secretless proxying, identity tokens, approvals, kill switch, attribution), see [docs/agents.md](docs/agents.md). Releases (signed binaries, image and chart) are described in [docs/releasing.md](docs/releasing.md).

## Integrations

A catalog of ready-made integrations, like a marketplace: GitHub, GitLab, Slack, Jira and Confluence, ServiceNow, Splunk, PagerDuty, Jenkins, OpenAI, Anthropic and more, plus generic templates for any Bearer, Basic, API-key or query-key API, and guides for tools that natively speak the CCP API (Ansible, Jenkins pipelines, your own scripts). In the console open **Integrations**, click **Use this integration**, and choose the Safe and the secret. Browse them in [integrations/](integrations/README.md); each one is a YAML file whose behavior is checked by tests.

## Web console

An embedded admin console (no extra install) configures safes, connectors, callers and CCP accounts, with
**Test connection** / **Test secret reference** buttons, an audit viewer and hot reload. It never stores or accepts
secret values: safe credentials (Pathfinder PATs, API keys) are entered as environment-variable or file references.
See [docs/admin-guide.md](docs/admin-guide.md). Everything the console does is also an API with a Swagger UI and OAuth 2.0 access tokens: see [docs/management-api.md](docs/management-api.md).

## Platforms

Runs on **Linux** and **Windows** (and in a container) as a single binary: a hardened systemd unit on Linux, a native Windows service
(`ccgateway service install`), and a non-root image. Both OS service paths are tested in CI. See [docs/deployment.md](docs/deployment.md).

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

Full walkthrough: [docs/getting-started.md](docs/getting-started.md). To run it as a service at boot, see
[docs/deployment.md](docs/deployment.md). Other commands: `ccgateway version`, `ccgateway -verify-audit audit.jsonl`,
`ccgateway gen-ca` (HTTPS interception), `ccgateway service ...` (Windows).

## Security model

- **Default deny.** No matching connector/account, or caller not permitted, gives 403, and the two cases are indistinguishable to the caller.
- **Callers**: every identifier configured on a caller must match (AND): source CIDR, client certificate (CN, DNS or URI SAN), a shared token, an identity token (Kubernetes service account, cloud or CI OIDC token), and, on the CCP endpoint only, `AppID`. `AppID` is a label, not a secret; pair it with something stronger. The client address is the TCP peer: `X-Forwarded-For` and the PROXY protocol count only from `trusted_proxies`. See [docs/caller-identity.md](docs/caller-identity.md).
- **Proxy**: client-supplied `Authorization`/`Proxy-Authorization` are stripped before injection; redirects are not followed (credentials never follow a redirect to another host); `CONNECT` is refused unless `proxy.mitm` is configured (then only for hosts with a connector the caller may use, with a per-host certificate from a customer-supplied, name-constrained CA); a plaintext upstream requires `allow_plaintext: true` per connector.
- **Secrets** live only in memory, are zeroed after use, and never appear in logs or the audit trail. Safe hold (Password Safe request) is released right after the read; failures also release.
- **Caching** is per provider (`cache_ttl`, default off). Leave Password Safe uncached unless rotation on check-in is not in play.
- **Audit** is hash-chained JSONL; `-verify-audit` detects edits and truncation.

## Known limits / next steps

- Workload Credentials authenticates with workload identity (a platform-issued OIDC token read from a file, no provisioned secret) or, as a fallback, a Pathfinder PAT. Password Safe/Secrets Safe use an API Key Policy registration (key + RunAs user, plus an extra `token=` PAT factor if required) or an OAuth client. The console signs admins in with OIDC SSO (authorization code + PKCE, no client secret, default-deny authorization) and/or a break-glass admin token supplied by reference.
- If check-in fails after a successful read, the broker currently fails the request (fail closed).
- Verified against mock safes only. A live run against real Password Safe/Secrets Safe and Workload Credentials tenants has not been done.

## Support and status

This is an open-source project released under the [Apache License 2.0](LICENSE). Unless stated otherwise it is **not** an officially
supported BeyondTrust product: use GitHub issues for bugs and questions and read [SECURITY.md](SECURITY.md) to report vulnerabilities.
See [CONTRIBUTING.md](CONTRIBUTING.md) to get involved.
