# Who is calling? Caller identity

A **caller** is an application the gateway serves. A request is allowed only when a caller matches it **and** that caller is listed on the connector or CCP account being used. Everything is default deny.

A caller can carry several identifiers, and **every identifier you set must match** (AND). Use more than one for anything you care about.

| Identifier | What it proves | Works on | Strength |
|---|---|---|---|
| Identity token (`jwt`) | a signed token from your cluster, cloud or CI says who the workload is | CCP and proxy | strong |
| Client certificate (`cert_cn`, `cert_dns`, `cert_uri`, `cert_uri_prefix`) | the caller holds a key your CA issued | CCP (mutual TLS) | strong |
| Shared token (`token_env`, `token_file`) | the caller knows a secret | CCP and proxy | medium: only as safe as where the secret is kept |
| Network range (`cidrs`) | where the connection came from | CCP and proxy | weak alone: shared addresses, NAT, and a load balancer all blur it |
| `app_id` | a label the application sends | CCP | none on its own: anyone can send any label |

Pair a network range with a token, certificate, or identity token. Never rely on `app_id` alone.

## Network range, and where the address comes from

The address is the TCP peer. Behind a load balancer that is the balancer, not your application. Two safe ways to see the real client, both only from addresses you list in `trusted_proxies`:

- **PROXY protocol** (`ccp.proxy_protocol` / `proxy.proxy_protocol: true`). For TCP/TLS pass-through balancers that send the header (for example AWS NLB with the option on, HAProxy, NGINX stream). The balancer should not also terminate TLS, or a client certificate cannot reach the gateway.
- **X-Forwarded-For**, for HTTP balancers that end TLS (for example AWS ALB, Google and Azure application gateways). The gateway reads the header from the right and stops at the first address that is not a trusted proxy, so a client cannot forge an address by adding its own entries. A malformed header means no network rule matches.

```yaml
trusted_proxies: ["10.0.0.0/16"]   # your load balancers' addresses, not your clients'
ccp:
  proxy_protocol: true
```

From any other peer, a PROXY header is refused and X-Forwarded-For is ignored. If the balancer ends TLS, the gateway listens on plain HTTP (`insecure_http: true`) on a private network only, and because the certificate cannot reach it, use a token or identity token for the caller.

## Client certificate

Needs mutual TLS on the CCP endpoint (`ccp.client_ca`). Match the common name, a DNS name in the certificate's subject alternative names, an exact URI (a SPIFFE ID), or a URI **prefix**. A prefix must end in `/`, so `spiffe://example.org/ns/billing/` cannot match `spiffe://example.org/ns/billing-admin/...`.

```yaml
callers:
  - name: billing
    cert_uri_prefix: ["spiffe://example.org/ns/billing/"]
    cidrs: ["10.0.0.0/8"]
```

## Shared token

```powershell
ccgateway gen-token        # prints a random 256-bit secret
```

Give the secret to the application's secret store and to the gateway **by reference**: an environment variable name or a file path. The config rejects a pasted token, and the gateway never writes it anywhere.

```yaml
callers:
  - name: ci
    token_env: CI_TOKEN          # the NAME of the variable
    cidrs: ["10.2.0.0/16"]
```

- **CCP:** send `Authorization: Bearer <token>`.
- **Proxy:** send it as proxy credentials: `curl -x http://ci:<token>@gateway:3128 ...` (any username, token as password) or `Proxy-Authorization: Bearer <token>`. The gateway removes it before the request leaves, so the upstream never sees it. Over a CONNECT tunnel it is sent once, when the tunnel opens, and covers everything inside.
- **Rotation:** `token_file` holds one token per line (or the env var holds several, comma-separated). Add the new one, move applications over, remove the old one. The file is re-read on every request, so there is nothing to reload.
- Secrets shorter than 20 characters never match.

On the proxy this travels in clear over plain HTTP unless the path to the gateway is private, so keep the proxy on a private network, or use an identity token (it is short-lived).

## Identity token (jwt)

The workload presents a signed token from an OpenID Connect issuer. The gateway checks the signature, issuer, audience and expiry, then your `subject`, `subject_prefix` and `claims` rules. At least one such rule is required: otherwise every token the issuer signs would match.

```yaml
callers:
  - name: billing-pods
    jwt:
      issuer: https://oidc.eks.example.com/id/ABC123
      audience: ccgateway
      subject_prefix: ["system:serviceaccount:billing:"]
```

The token goes in the same headers as a shared token (CCP: `Authorization`, proxy: `Proxy-Authorization`). Keys come from the issuer's discovery document by default. If the issuer is not reachable from the gateway, use `jwks_url`, or `jwks_file` with an exported key set (re-read when the file changes), and `ca_file` for a private CA.

| Where the application runs | Token | Issuer |
|---|---|---|
| Kubernetes | a projected service-account token with `audience: ccgateway` | the cluster's OIDC issuer; subject is `system:serviceaccount:<namespace>:<name>` |
| Cloud VM | the cloud's instance identity token for an audience you choose | the cloud's issuer |
| Cloud container service | the same, from the service's identity | the cloud's issuer |
| CI | the job's OIDC token | the CI system's issuer |
| On-premises | a SPIFFE JWT-SVID, or your own OIDC provider | your issuer |

For a Kubernetes pod, project the token and send it:

```yaml
volumes:
  - name: gw-token
    projected:
      sources:
        - serviceAccountToken: {audience: ccgateway, expirationSeconds: 600, path: token}
```

If the issuer is not public (a private or on-premises cluster), export its keys with `kubectl get --raw /openid/v1/jwks`, mount the result, and set `jwks_file`.

## Time-boxed access and the kill switch

Give an agent or a job access for as long as it needs and no longer, and be able to cut it off at once.

```yaml
callers:
  - name: nightly-reconcile-agent
    jwt: {issuer: https://oidc.eks.example.com/id/ABC123, audience: ccgateway, subject: [system:serviceaccount:agents:reconcile]}
    not_before: "2026-12-01T22:00:00Z"
    expires: "2026-12-02T02:00:00Z"      # access ends by itself at this time
  - name: partner-sync
    cidrs: ["10.4.0.0/16"]
    disabled: true                        # suspended: refused at once
```

- `not_before` and `expires` are RFC 3339 times (with `Z` or an offset). Outside the window the caller does not match: the client gets the same `403` as for any refusal, and the audit log says `caller <name> is not valid yet`, `expired` or `disabled`.
- `disabled: true` is the kill switch. It applies on the next request after the configuration reloads.
- **How to apply it:** in the console, tick **Suspended** and save (immediate on that instance). With a file, edit it (it reloads with `watch_config`, or send `SIGHUP`). In Kubernetes, change the chart values or the ConfigMap; the pods pick it up within about a minute (`watch_config`) and each instance applies it independently. For a fleet, GitOps or the ConfigMap is the one place to do it.
- **It also takes back what the caller may have been handed.** When a caller is disabled (by a reload), when its window ends (checked every 15 seconds), or when you press **Revoke its secrets now** in the console, the gateway drops the cached value of every secret that caller may use and revokes the dynamic-secret leases among them, so a credential already given to it stops working wherever the destination lets a lease be revoked. Each is written to the audit log (`kind: revoke`).
- **Limits of that:** the cache and leases are shared by everyone who uses a secret, so other callers of the same secrets simply get a fresh value (a new lease) on their next request. A lease the destination cannot revoke (for example AWS STS credentials) expires on its own, and a static secret the caller has already copied cannot be recalled: rotate it in the Safe. Short-lived credentials remain the best limit.
- Clocks matter: keep instances on NTP, since each one compares the times against its own clock.

## Who is the agent? Attribution in the audit log

A caller name such as `billing-pods` says which group of workloads called. For agents and other non-human identities you usually need more: *which* agent, in *which* run. Every audit entry therefore carries two clearly separated things.

**`actor`: what the gateway verified.**

```json
"actor": {"subject": "system:serviceaccount:agents:planner", "issuer": "https://oidc.eks.example.com/id/ABC123",
          "via": ["jwt"], "claims": {"run_id": "run-77"}}
```

- `subject` is a verified identity token's `sub`, or a client certificate's URI (a SPIFFE ID) or common name.
- `via` lists what was checked: `cidr`, `cert`, `token`, `jwt`, `app_id`.
- `claims` holds only the token claims you list in the caller's `audit_claims`, for example an agent id or a run id the token carries. Nothing else from the token is logged.

**`asserted`: what the client said about itself, unchecked.**

```json
"asserted": {"X-Agent-Id": "planner-3", "Reason": "nightly reconcile"}
```

Headers you list in the top-level `audit_headers`, and a CCP request's `Reason` parameter, are copied here, cleaned and shortened. They help an operator read the log; they can be wrong or forged, so the gateway **never** uses them to decide anything. Do not put credentials in them: `Authorization`, `Proxy-Authorization` and `Cookie` cannot be listed.

```yaml
audit_headers: [X-Agent-Id, X-Task-Id]
callers:
  - name: agents
    jwt:
      issuer: https://oidc.eks.example.com/id/ABC123
      audience: ccgateway
      subject_prefix: ["system:serviceaccount:agents:"]
    audit_claims: [run_id]
```

## On behalf of: an MCP gateway or other intermediary speaking for an agent

Often the workload that calls the gateway is not the identity you care about. An MCP gateway, an orchestrator or a tool server makes the request, but **for** a particular agent or user. A plain identity token names only the intermediary, so the audit log could say only "the MCP gateway asked", and a per-run limit or an approval would be shared by every agent behind it.

A delegation token (RFC 8693 token exchange) names both: `sub` is the agent (or user) the request is for, and the `act` claim names the party acting for it.

```json
{"sub": "agent:planner-3", "act": {"sub": "mcp-gateway-1"}, "iss": "...", "aud": "ccgateway", "exp": 1700000000}
```

The gateway verifies it like any identity token (signature, issuer, audience, expiry) and then:

- records the **agent** as the verified actor and **who presented the token** as `acted_by` in the audit log (`"actor": {"subject": "agent:planner-3", "acted_by": ["mcp-gateway-1"]}`; a chain of delegations is listed outermost first, up to five deep);
- uses the agent as the actor for **per-actor limits** and **approvals**, so each agent behind the gateway has its own budget and its own approvals;
- lets you require who may speak for them, with `act_subject` / `act_subject_prefix`, which match the party that presented the token. A token with no `act` claim never matches a caller that sets them.

```yaml
callers:
  - name: agents-via-mcp-gateway
    jwt:
      issuer: https://login.example.com
      audience: ccgateway
      subject_prefix: ["agent:"]            # the agents it may speak for
      act_subject: ["mcp-gateway-1"]        # and the only party that may do the speaking
    audit_claims: [run_id]
```

The gateway only reads the token it is given: whether your identity provider can issue delegation tokens (token exchange with an actor) is up to it, and the intermediary has to obtain one per agent or request and present it as the Bearer token. Where that is not available, the intermediary can send an `X-Agent-Id` header that the gateway records as **asserted** (never trusted), which is better than nothing but is not proof.

## What has been tested

Tested in this repository: network ranges, trusted proxies and X-Forwarded-For (including forged and malformed headers), the PROXY protocol listener, certificate name matching, shared tokens (rotation, short secrets, the proxy forms, the header never reaching the upstream), tokens carried through CONNECT tunnels, and identity tokens against a local OIDC issuer (discovery, key URL, key file, wrong audience, issuer, signer, subject, claim and expiry).

**Not yet tried with the real thing:** each cloud's and cluster's actual issuer, and each load balancer's exact behavior. The table above and the balancer notes come from general knowledge of those products; check your provider's documentation for the issuer URL and the token's claims, and tell us what you find so this page can be corrected.

## Choosing, by environment

- **On-premises:** a client certificate (CCP) or a shared token plus a network range. Add an identity token if you run an OIDC provider or SPIFFE.
- **Cloud VMs:** the instance identity token. A shared token plus the VM's private range works too.
- **Kubernetes:** a projected service-account token. NetworkPolicy still limits who can reach the gateway at all (see [kubernetes.md](kubernetes.md)).
- **Cloud containers behind a balancer:** an identity token or shared token, with `trusted_proxies` if you also use a network range.
- **Always:** keep the gateway on a private network or private endpoint where you can, and never expose the proxy to the internet.
