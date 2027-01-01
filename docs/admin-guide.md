# Credential Gateway: Administrator Guide

This guide takes you from nothing to an application receiving a safe credential through the gateway,
using the web console. You do not need to write YAML or call safe APIs yourself.

## 1. Concepts

| Term | Meaning |
|---|---|
| **Safe** | A BeyondTrust source of secrets that the gateway reads from: Workload Credentials, Password Safe (managed accounts) or Secrets Safe. You can add several of each. |
| **Connector** | A rule for the injecting proxy: *requests to this host get this secret injected this way, for these callers*. |
| **Caller** | An application, job or agent allowed to use the gateway, identified by network range, client certificate, a shared token, an identity token and/or AppID. Every identifier you set must match ([caller-identity.md](caller-identity.md)). |
| **CCP account** | A mapping from a CCP request (`AppID`, `Safe`, `Object`) to a safe secret, for apps already using a CCP-style API. |

The gateway **never stores secrets**. For Workload Credentials it can authenticate with **workload identity** (a short-lived token your platform issues, so no secret is provisioned at all). Password Safe and Secrets Safe need one credential per safe, supplied by your platform (section 3). Everything else is fetched from the safes on demand.

## 2. Install and first start

> **Fastest path:** run `ccgateway init`. It creates a ready-to-run folder (config, admin token, self-signed certificate) and tells you
> the exact commands to start it. See [getting-started.md](getting-started.md). The steps below are the manual equivalent.

1. Build or obtain `ccgateway` (single binary) or the container image (`deploy/Dockerfile`).
2. Copy `config.example.yaml` to `config.yaml` and set only the listeners and the `admin:` block:

```yaml
audit_file: ./audit.jsonl
connectors_dir: ./connectors
admin:
  listen: 127.0.0.1:9443          # keep on loopback or an admin-only network
  tls_cert: ./certs/server.crt
  tls_key: ./certs/server.key
  token_env: CCGW_ADMIN_TOKEN     # or token_file: /run/secrets/ccgw_admin_token
proxy:
  listen: :3128
ccp:
  listen: :8443
  tls_cert: ./certs/server.crt
  tls_key: ./certs/server.key
```

3. Generate a long random admin token and provide it through the platform (never in the file):

```powershell
$env:CCGW_ADMIN_TOKEN = [Convert]::ToBase64String((1..32 | % { Get-Random -Max 256 }) -as [byte[]])
.\ccgateway.exe -config config.yaml
```

4. Browse to `https://127.0.0.1:9443` and sign in with the token (or set up single sign-on, next section).

The console saves changes back to `config.yaml` (previous version kept as `config.yaml.bak`) and applies them
immediately, with no restart. A change that fails validation is refused and the running configuration is untouched.
Listener addresses and certificates are read-only in the console and need a restart.

## 2a. Single sign-on (OIDC) for the console

Admins can sign in with your identity provider (Microsoft Entra ID, Okta, Keycloak, Google Workspace, or any OpenID Connect provider)
instead of, or alongside, the admin token. The gateway is a **public client** using the authorization-code flow with **PKCE**, so
there is **no client secret** to create, store or rotate.

### 1. Register the gateway at your identity provider
- Create an application of type **public client** (Entra: *Mobile and desktop / SPA*; Okta: *SPA* or *Native* with PKCE; Keycloak: client authentication **off**).
- Redirect URI: `https://<gateway-host>:9443/auth/callback` (exactly the value you put in `redirect_url`).
- Scopes: `openid profile email` (the gateway always adds `openid`).
- If you authorize by group, make the IdP include a **groups** claim in the ID token (Entra: *Token configuration → groups claim*; Okta: add a groups claim to the authorization server).

### 2. Configure the gateway

```yaml
admin:
  listen: 127.0.0.1:9443
  tls_cert: ./certs/server.crt
  tls_key: ./certs/server.key
  token_env: CCGW_ADMIN_TOKEN          # optional break-glass fallback; omit for SSO only
  oidc:
    issuer: https://login.example.com/realms/corp
    client_id: credential-gateway
    redirect_url: https://gateway.example.com:9443/auth/callback
    # Who may administer. DEFAULT DENY: at least one rule is required.
    group_claim: groups
    admin_group: gateway-admins          # a group name or id, depending on the IdP
    # reader_group: gateway-readers      # may only look
    # approver_group: gateway-approvers  # may approve requests, not change configuration
    # session_ttl: 1h                    # how long a sign-in lasts (default 8h, 5m to 24h)
    # allowed_subjects: ["00u1abc..."]   # immutable IdP user ids ("sub"): the most robust allowlist
    # allowed_emails: ["ann@example.com"]  # only honored when the IdP says email_verified
```

Restart the gateway. The login page then shows **Sign in with SSO**.

### Who is allowed in
Having an account at your IdP is **not** enough; the user must match a rule:

| Rule | Matches |
|---|---|
| `admin_group`, `approver_group`, `reader_group` + `group_claim` | the claim equals the group, or is a list containing it. The group decides the role (below) |
| `allowed_subjects` | the user's immutable `sub` id |
| `allowed_emails` | the email (case-insensitive) **and** `email_verified: true` |

Prefer groups or `allowed_subjects`. Email addresses can be changed or unverified at some providers, which is why `allowed_emails`
is ignored unless the IdP asserts the email is verified. (`allow_unverified_email: true` overrides this; only use it with an IdP you
fully control.) **Microsoft Entra** does not send `email_verified`: use a group (object id) or `allowed_subjects`. Entra also stops
including groups in the token for users in very many groups (use *groups assigned to the application*).

### Roles
What a signed-in person can do depends on how they got in:

| Role | How | Can |
|---|---|---|
| **reader** | `reader_group` | look: Safes, connectors, callers, CCP accounts, approvals, the audit log |
| **approver** | `approver_group` | everything a reader can, and approve, deny and revoke approvals. Cannot change configuration |
| **administrator** | `admin_group` | everything a reader can, and change configuration, test connections, clear the cache and revoke a caller. Can also approve **unless `approver_group` is set** |
| **administrator** | `allowed_subjects`, `allowed_emails`, the break-glass token | everything, as before |

A person in several groups gets all of what they allow. Setting `approver_group` is how you separate the two duties: from then on the people who change configuration cannot approve their own change. A reader still sees every caller's identifiers and the audit log, so give the role to people who may see them. Buttons a role cannot use are hidden in the console, and the gateway refuses the call (`403`) even if it is sent directly. The console shows the role next to the name, and each sign-in is in the audit log with its role.

The break-glass admin token is for emergencies when SSO is down. It has full access, appears in the audit log as `admin-token (break-glass)`, and its session lasts one hour.

#### Letting Entitle (or another access manager) control roles
The gateway reads groups when someone signs in. If your access manager (BeyondTrust Entitle, for example) grants and removes membership of these groups at your identity provider, with an approval and an end time, then who can use the console is governed there and the gateway needs nothing else. Set `session_ttl` to the longest you will wait for a removal to take effect: a person removed from a group keeps their current session until it ends, and cannot sign in again after that. To have Entitle grant and revoke roles directly, with a revoke ending live sessions, use the adapter: [entitle.md](entitle.md).

### Safeguards
State and nonce are random and single use; the state is bound to the browser that started the login (a cookie), so a callback link
opened in a different browser is refused; the ID token's signature, issuer, audience and expiry are verified; the redirect after login
is fixed (no open redirect); error text from the IdP is never shown. Every sign-in, denial and failure is in the audit log with the
admin's identity, and the console records which admin made each change. If the IdP is unreachable the gateway still runs and the
admin token (if configured) still works. Sessions last 8 hours unless `session_ttl` says otherwise; **Sign out** ends the gateway session but not your IdP session.

## 2b. Branding the console

The console's colors and product name are configuration, not something a console user edits. Set them under `admin.theme`:

```yaml
admin:
  theme:
    preset: beyondtrust        # default | beyondtrust
    product_name: Acme Credential Gateway   # optional, plain text, up to 40 characters
    # Optional overrides, each #RRGGBB hex and nothing else. They win over the preset.
    primary: "#1903A6"         # buttons, links, selected step
    header: "#030973"          # the top bar
    accent: "#FF5400"          # highlights, such as the selected tab's underline
```

- `default` (or leaving `theme` out) keeps the console's own look. Any of the three colors can be set on its own, with or without a preset.
- The `beyondtrust` preset uses BeyondTrust Blue `#1903A6`, Navy `#030973` and Orange `#FF5400`. **It is an unofficial tie-in: the BeyondTrust names and colors belong to BeyondTrust.** Use your own colors if you do not want that association.
- Only `#RRGGBB` is accepted. Anything else (a color name, `url(...)`, quotes, a semicolon) stops startup, as does an unknown key under `theme`. This keeps the console's strict Content-Security-Policy as it is.
- The console follows the operating system's light or dark setting. In dark mode it lightens `primary` and `accent` just enough to stay readable on the dark surface, and it picks black or white text for whatever is on top of a color.
- Contrast is checked. If `primary` is under 4.5:1 on the light page, or `accent` under 3:1, the gateway logs a warning at startup and the console shows a notice; the colors are still applied, so the choice stays yours.
- The sign-in page is themed too: `GET /api/theme` returns only the resolved colors and the name, without signing in. Changes take effect when the configuration is reloaded; reload the browser page to see them.

## 3. How the gateway authenticates to each safe

| Safe | Preferred | Needs a provisioned secret? |
|---|---|---|
| **Workload Credentials** | **Workload identity**: the platform issues a short-lived OIDC token (Kubernetes projected service-account token, CI/cloud identity token) whose audience is your site ID. The gateway reads that token from a file and sends it as the bearer token. | **No** |
| Workload Credentials (fallback) | Pathfinder Personal Access Token | Yes (a PAT) |
| **Password Safe / Secrets Safe** | API Key Policy registration (key + RunAs user, + PAT if the registration requires it), or OAuth client credentials | Yes (one per safe) |

Where a secret is needed, the console asks for the **name of an environment variable** or the **path to a file**, never the secret itself. If you try to submit a literal key or token, it is rejected.

| Platform | How to supply a value or token file |
|---|---|
| Docker / Compose | `secrets:` mounted at `/run/secrets/<name>`, then choose **File path** |
| Kubernetes | Projected service-account token (workload identity) or a Secret mounted as a file / `secretKeyRef` |
| Windows service | Machine-level environment variable, or a file readable only by the service account |
| systemd | `LoadCredential=` or `EnvironmentFile=` with mode 0600 |

Token files are re-read on every use, so a rotating workload-identity token or a rotated PAT needs no restart.

## 4. Safe setup checklists

### Workload Credentials
**Workload identity (recommended, no secret):**
1. In Pathfinder, register your platform's **OIDC issuer** and grant the gateway's identity read access to only the secrets it should serve. The token's audience must be your **Site ID**.
2. Make the platform write the gateway's identity token to a file (for Kubernetes, a projected service-account token with that audience).
3. In the console: **Safes → + Workload Credentials**. Enter the site ID, choose **File path**, and enter the token file's path. **Test connection**.

**SPIRE JWT-SVID:** if you run SPIRE, a `spiffe-helper` sidecar can write a JWT-SVID (audience = your site ID) to the token file instead, provided your site trusts the SPIRE issuer. See [spiffe.md](spiffe.md#signing-in-to-a-workload-credentials-safe-with-a-jwt-svid).

**Personal Access Token (fallback):** create the PAT in Pathfinder for an identity limited to the secrets the gateway should serve (PATs may need enabling for your site), supply it as an environment variable or file, and enter that reference instead.

### Password Safe
1. In BeyondInsight (**Configuration → General → API Registrations**), create an **API Key Policy** registration for the gateway with an authentication rule for the gateway's source IP, and note its key. Activate it.
2. Optional hardening: tick **Personal access token required** on that registration and create the PAT for the RunAs user in the BeyondInsight console. A PAT is an *additional factor* alongside the key and RunAs user; it cannot be used alone, and it is not available on API Access Policy (OAuth) registrations.
3. Give the RunAs user the least access it needs: request/check-out on the specific managed accounts.
4. In the console: **Safes → + Password Safe**. Choose `apikey` (key + RunAs user, plus PAT if the registration requires it) or `oauth` (an API Access Policy registration: client ID + secret reference, no PAT). **Test connection**.

Each read of a managed account is a *request → credential → check-in*. Password Safe may rotate the password on check-in
(per your account policy); do not enable caching for such accounts.

### Secrets Safe
Same API registration and access as Password Safe; grant the RunAs user read access to the folders involved.

All three Secrets Safe secret types are supported. The gateway looks up the secret's type first, then reads it:

| Type | Fields available to connectors/templates | Default injection |
|---|---|---|
| Credential | `username`, `password` | as before |
| Text (up to 4096 characters) | `text` | used automatically where `password` is expected (bearer, header, query, CCP `Content`) |
| File (up to 5 MB) | `content` (the file's bytes), `filename`, `filehash` | `content` is used automatically; useful for PEM keys or certificates |

Text and file values are only decrypted for the one exact secret you reference; other secrets matching the title are never read.

## 5. Create a connector (proxy injection)

**Connectors → + New connector**

1. **Destination host** (and optional path prefix): the service the app calls, e.g. `api.example.com`, `/v1`.
2. **Safe** and the **secret reference** (path, or system + account, or folder + title). Use **Test secret reference**; it confirms the secret exists and lists its *field names* (values are never shown).
3. **How to inject**: Basic, Bearer, custom header, query parameter, a header template (e.g. `Token {{.password}}`).
4. **Allowed callers**: tick who may use it. Nobody is allowed by default.
   A connector can also require a person to approve before it hands out a credential ([approvals.md](approvals.md)).
   Optional per connector: HTTP methods, header rules and an egress guard ([routing-and-safety.md](routing-and-safety.md)), and request limits ([limits.md](limits.md)).
5. Save. The page shows the exact `curl` an application would use.

Applications then use the gateway as an HTTP proxy for `http://api.example.com/...`. The gateway connects to the destination over HTTPS and adds the credential. Any credentials the application sent are removed, and redirects are not followed.

### Dynamic secrets (Workload Credentials)

For a Workload Credentials connector set **Secret type** to `dynamic` and the path to the dynamic secret (for example `prod/aws-role`).
Each use generates a short-lived credential (a *lease*). The gateway reuses a lease until 30 seconds before it expires, then generates
a new one, and revokes outstanding leases on shutdown or config reload. Some leases (for example AWS STS assumed roles) cannot be
revoked and simply expire.

The credential's fields keep the names the safe returns (for example `accessKeyId`, `secretAccessKey`, `sessionToken`, `client_id`, `client_secret`),
so inject them with a **header template**, e.g. `{{.client_secret}}`.

### HTTPS proxy settings (CONNECT interception)

Most applications simply set an HTTP proxy and call `http://host/...`, which needs nothing extra. Some clients can only speak
HTTPS through a proxy (they send `CONNECT host:443`). To support them the gateway terminates the tunnel, injects the credential,
and re-encrypts to the destination. This needs a **CA that your clients trust**:

1. Create a CA that can only ever issue for the hosts you list (name constraints limit the damage if its key leaks):

```powershell
.\ccgateway.exe gen-ca -out .\certs -permit "api.example.com,*.corp.example"
```

   A host reached by IP address is allowed only if you list the address or a CIDR in `-permit` (for example `-permit "10.1.2.0/24,api.example.com"`).
   Or issue a CA from your own PKI. It must be a CA certificate that can sign certificates, and it should carry name constraints: the gateway logs a warning at start when it has none.
2. Point the proxy at the files (the key is read from disk by path, never stored in the config):

```yaml
proxy:
  listen: :3128
  mitm:
    ca_cert: ./certs/ca.crt
    ca_key: ./certs/ca.key      # protect like any CA key: service account read-only access
```

3. Install **only `ca.crt`** in the trust store of the applications that use the proxy. Never distribute `ca.key`.
4. Restart the gateway (the CA is read at startup and on config reload).

Safeguards: a tunnel is accepted only for a host that has a connector the caller may use (anything else gets 403); the certificate is
issued for exactly that host (a client asking for another name is refused); leaf certificates last 24 hours and live only in memory;
and every request inside the tunnel is checked against the connector's host, path prefix and callers like any other request.
Applications that pin certificates will reject the gateway's certificate and must use plain-HTTP proxying instead.

## 5c. Running several instances

Rate-limit budgets, the 429 cooldown, probes and metrics, JSON logs, graceful shutdown, config reload and the read-only console are in [operations.md](operations.md).

## 5b. Caching

Caching is configured per Safe (a default) with optional overrides on a connector or CCP account, and is watched on the **Cache** tab. See [caching.md](caching.md) for the settings, how change-marker revalidation works for each Safe, TTL guidance (including Password Safe rotation), and clearing the cache.

## 5a. Integrations catalog

**Integrations** lists ready-made setups. For an HTTP API (GitHub, GitLab, Slack, Atlassian Cloud, ServiceNow, Splunk HEC, PagerDuty, Jenkins, Artifactory, Terraform, Vault, Elasticsearch, Grafana, Stripe, Twilio, OpenAI, Anthropic, and generic Bearer / Basic / header / query templates), **Use this integration** opens the connector form with the destination host and the injection already filled in. Choose the Safe and the secret, tick the callers, and save. For tools that natively speak the CCP API (Ansible, Jenkins pipelines, your own scripts) the entry shows the setup steps and ready-to-copy snippets.

Every entry has a page in [`integrations/docs/`](../integrations/README.md) listing what the secret must contain, the connector, a test command and exactly what the gateway sends. The behavior is checked by tests: each entry declares the header or parameter it produces and the test verifies it. Some hosts differ per customer (your Jira site, your Jenkins server); those entries tell you to change the host.

## 6. Callers and CCP accounts

**Which field is returned.** The CCP response's `Content` is the secret's `password` field, or `text`, or `content` (Secrets Safe text and file secrets). A Workload Credentials secret can have any field names: set **Secret field to return as Content** on the account (`content_field`) to the one to return. If the secret has no usable field, the request fails with `CCGW002` and a message that lists the field names (never values), rather than returning an empty password.

For applications written for a CCP API: besides `AppID`, `Safe`, `Folder` and `Object` they may send `UserName`, `Address`, `Database` and `PolicyID`, and `Reason` (recorded in the audit log). Declare the attributes an account has (`username`, `address`, `database`, `policy_id`, in the **CCP attributes** section of the account form): a request that supplies a filter the account does not declare is refused with `400` (never silently ignored, which could hand back the wrong credential), and a different value is treated as not found. 

**Finding an account without its Object.** With `Safe` and `Object` the lookup is exact. If `Object` is missing, the gateway looks for the one account that matches every attribute the request supplies (`UserName`, `Address`, `Database`, `PolicyID`, as parameters or in `Query`); an account that does not declare a supplied attribute does not match. A `Safe` alone never picks an account. Only accounts the caller may use are counted: one match is served, several give `400` (`CCGW003`, "matches more than one account"), none gives the usual `403`. With `QueryFormat=Regexp`, each value is a regular expression that must match a whole property, ignoring case (for example `Query=Safe=Prod;Object=db-w.*`); an invalid or over-long (256) pattern gets `400`. Any other `QueryFormat`, or a `Query` field other than `Safe`, `Folder`, `Object`, `UserName`, `Address`, `Database` and `PolicyID`, is refused. These behaviours follow CCP's documented parameters as understood from public documentation and have not been checked against a live CCP. The response also carries `PasswordChangeInProcess: false`: the gateway only reads Safes and never changes a password.

**Callers & CCP**: add callers with source CIDRs, a client certificate (name, DNS name or URI), a shared token, an identity token (Kubernetes, cloud, CI) and/or AppID. *All* identifiers you set must match. See [caller-identity.md](caller-identity.md) for which to choose on-premises, in cloud VMs, in Kubernetes and in cloud containers, and for load balancers.
An AppID is only a label (anyone can type it), so always pair it with a CIDR or client certificate. AppID only exists on the CCP endpoint, so use a separate caller for proxy-only apps.

Add CCP accounts to serve `GET /AIMWebService/api/Accounts?AppID=&Safe=&Object=` from any safe. The response contains `Content` (password), `UserName`, `Address`, `Name`, `Folder`.

## 7. Audit

**Audit** shows the newest events: who asked for what, allowed or denied, and which safe. Each entry carries the verified actor (a token's subject, a certificate's identity), what the client claimed about itself, and a request ID that also reaches the destination. Secret values are never logged. The log can also be forwarded to a SIEM ([audit-sinks.md](audit-sinks.md)).
**Verify hash chain** detects edited or truncated logs. Also available from the command line: `ccgateway -verify-audit audit.jsonl`.

## 8. Troubleshooting

| Symptom | Check |
|---|---|
| Test connection says *authentication failed* | Token/key wrong or expired; PAT factor not enabled on the registration; gateway IP not allowed by the API registration. |
| *env var … is empty* | The variable is not set in the gateway **process** environment (services need a restart to see new machine variables). |
| Proxy returns 403 | No connector matches the host, path and method, or the caller is not in the connector's allowed list (the two look identical on purpose). Open **Audit**: the detail also says if the caller is disabled, expired or not yet valid, or that a person must approve first. |
| CCP returns 403 | Same, for the account. `CCGW006` means a person must approve it first ([approvals.md](approvals.md)). |
| 429 from the gateway | A limit you set was reached ([limits.md](limits.md)); `Retry-After` says when to retry. A `503` with `Retry-After` is the *Safe* rate limiting the gateway ([operations.md](operations.md)). |
| Proxy returns 502 *upstream unreachable* | The destination is down, or it is a loopback, link-local or cloud-metadata address and the connector lacks `allow_internal_upstream` ([routing-and-safety.md](routing-and-safety.md)). |
| Proxy returns 502 *credential unavailable* | Open **Audit**, see the detail; use **Test secret reference** on the connector. |
| Saving is refused | The message names the problem (unknown safe or caller, bad name, literal secret). |

## 9. Security notes

- Run the console on loopback or an admin network with TLS; the token is the only credential protecting it. Five failed token sign-ins per minute from one address lock that address out for a minute. Prefer SSO and keep the token only as break-glass (or omit it).
- Give the gateway's safe identities least privilege; the gateway can read every secret its connectors and accounts reference.
- Plain-HTTP destinations require an explicit per-connector opt-in.

> **Terminology:** *Safe* in this guide means a BeyondTrust source you connect (an instance of Workload Credentials, Password Safe or Secrets Safe). It is unrelated to the `Safe` parameter of CCP requests, which is just a label your CCP account maps to a secret.
