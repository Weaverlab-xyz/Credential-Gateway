# Running on Kubernetes

The Helm chart in [`deploy/helm/credential-gateway`](../deploy/helm/credential-gateway) runs the gateway as a resilient, scalable service. It pairs with [caching](caching.md) and the per-Safe rate-limit budget described in [operations](operations.md), so many replicas can serve many applications without exceeding BeyondTrust's API limits.

## How it fits together

- **Independent replicas.** No shared state and no leader. Each replica caches on its own and takes `1/fleet_size` of every Safe's rate budget, so the fleet as a whole stays inside the limit.
- **Declarative config.** The chart renders `config.yaml` and one file per connector into ConfigMaps. The console is read-only (it offers *Copy YAML*), so Git stays the source of truth.
- **Live reload.** Safes, connectors, callers, CCP accounts and the fleet size reload from the ConfigMap without restarting pods (`watch_config`). Pods restart only for settings that cannot reload: listeners, TLS, logging, mounts and the image.
- **No secrets in values.** The chart refuses a literal `api_key`, `client_secret`, `token`, `runas_password` or `pat`. Credentials are files from a mounted Secret (`secretMounts`) or, for Workload Credentials, a projected service-account token (`workloadIdentity`).

## Install

Workload Credentials with Kubernetes workload identity (no stored credential at all):

```yaml
# values.yaml
replicaCount: 3
gateway:
  tls:
    existingSecret: gateway-tls        # tls.crt / tls.key for the CCP endpoint
workloadIdentity:
  enabled: true
  audience: <your Workload Credentials site ID>
safes:
  - name: wlc
    type: workloadcreds
    site_id: <your site ID>
    token_file: /var/run/secrets/workload-identity/token
    cache_ttl: 5m
    cache_refresh_ahead: 30s
    rate_limit_rps: 20
callers:
  - name: apps
    cidrs: ["10.0.0.0/8"]
connectors:
  github:
    match: {host: api.github.com}
    provider: wlc
    ref: {path: prod/github/token}
    inject: {type: bearer}
    callers: [apps]
```

```powershell
# from a published release (see releasing.md), or use ./deploy/helm/credential-gateway from a checkout
helm install gateway oci://ghcr.io/weaverlab-xyz/charts/credential-gateway --version 26.2.0 -n credential-gateway --create-namespace -f values.yaml
helm test gateway -n credential-gateway
```

Applications then use the `gateway-credential-gateway` Service: proxy port `3128`, CCP port `8443`. With `gateway.listeners.reverse.enabled: true` the Service also exposes the reverse proxy on port `8444` for MCP clients that can only be given a URL and a header (see [reverse-proxy.md](reverse-proxy.md)); it uses the same TLS Secret as the CCP endpoint. Behind an ingress or load balancer, turn response buffering off for that port (for ingress-nginx, `nginx.ingress.kubernetes.io/proxy-buffering: "off"`) and allow long idle connections (`proxy-read-timeout`), or server-sent events will stall; set `streamIdleTimeout` so abandoned connections are cleaned up. To let MCP clients sign in with OIDC, set `gateway.listeners.reverse.oauth` (one of `publicURL`, `publicURLEnv` (a variable you set with `extraEnv`) or `publicHosts`, plus `authorizationServers` and `scopes`); each authorization server must be the `jwt.issuer` of a caller, see [mcp-oidc.md](mcp-oidc.md). Password Safe and Secrets Safe use an API key or OAuth secret mounted from a Secret:

```yaml
safes:
  - name: ps
    type: passwordsafe
    base_url: https://passwordsafe.example.com
    auth: apikey
    api_key_file: /var/run/secrets/ps/api-key
    runas: svc-gateway
secretMounts:
  - name: ps
    secretName: ps-credentials
    mountPath: /var/run/secrets/ps
```

## SPIFFE: the gateway's own SVID

With a SPIRE agent on the nodes, the gateway can present its own SPIFFE identity and follow the agent's live bundles ([spiffe.md](spiffe.md#the-gateways-own-svid-and-live-bundles-the-workload-api)):

```yaml
spiffe:
  workloadApi:
    socket: unix:///spiffe-workload-api/spire-agent.sock
    mount: {type: csi}          # the SPIFFE CSI driver (csi.spiffe.io); or hostPath, or none to mount it yourself
gateway:
  listeners:
    ccp: {tlsSpiffe: true}      # no gateway.tls.existingSecret needed for a listener that sets this
    reverse: {enabled: true, tlsSpiffe: true}
```

- The chart mounts the agent's socket directory read-only at `mount.path` (default `/spiffe-workload-api`); the socket must be a file under it. `mount.type: hostPath` mounts `mount.hostPath` (default `/run/spire/agent-sockets`) from the node instead. A `tcp://` address needs no volume.
- Register the gateway's pod with SPIRE (for example by namespace and service account) so the agent issues it an SVID. **The pod is not ready until the first SVID arrives** (`/readyz`), so a missing registration shows as pods that never become ready, not as an outage.
- The console, if enabled, still uses `gateway.tls.existingSecret`.
- `tlsSpiffe` changes the listener setup and restarts the pods; changing the socket address alone reloads live. The `ci/spiffe-values.yaml` fixture is the tested example.
- **Not verified:** the CSI driver and the mount in a real cluster, a real SPIRE agent, and Windows nodes (use `tcp://` or `npipe:` there).

## SPIFFE: signing in to Workload Credentials

Instead of a projected service-account token, a `spiffe-helper` sidecar can keep a SPIRE JWT-SVID in a memory-backed volume shared with the gateway (`spiffeHelper`, which reuses the `spiffe.workloadApi` socket above). Point the Safe's `token_file` at `<spiffeHelper.mountPath>/<fileName>` (default `/var/run/secrets/spiffe-jwt/token`). The chart has no default image: set `spiffeHelper.image.repository` and `tag` to one you have verified. This only works if your Workload Credentials site trusts the SPIRE issuer, which the gateway cannot check; read [spiffe.md](spiffe.md#signing-in-to-a-workload-credentials-safe-with-a-jwt-svid) first, including the test procedure. `ci/spiffe-helper-values.yaml` is the tested example. **Not verified:** a real spiffe-helper and a real site.

## Scaling and the rate limit

`fleet_size` tells each replica how many peers share a Safe's budget. The chart derives it: an explicit `gateway.fleetSize`, else `autoscaling.maxReplicas`, else `replicaCount`. Using the maximum means the fleet can never exceed the budget even at full scale. Set `rate_limit_rps` per Safe to the *whole fleet's* allowance.

Autoscaling (`autoscaling.enabled`) scales up quickly and down slowly. Because replicas cache independently, scaling out adds cold caches, so keep `cache_ttl` generous and use `cache_refresh_ahead` for hot secrets.

## Resilience

- Rolling updates use `maxUnavailable: 0`. On shutdown a pod goes unready first (`shutdown_delay`), waits for the Service to drain, then finishes in-flight requests, so a restart drops no requests.
- A PodDisruptionBudget applies once there is more than one replica; pods spread across nodes and zones.
- Probes: startup and liveness on `/healthz`, readiness on `/readyz`, all on the ops port (`8081`).
- A throttled Safe produces `503` plus `Retry-After` to clients (audit outcome `throttled`) rather than a retry storm.

## Management API

The console is read-only in Kubernetes, and so is the API: with `gateway.admin.api` set (an OAuth issuer and audience) automation can read, test and preview with an access token, but changes are made in your values or ConfigMap. See [management-api.md](management-api.md).

## Network and observability

- `networkPolicy.enabled` denies ingress unless you list `allowFrom`; the ops port is open only to `allowMetricsFrom`. The ops port is never on the caller-facing Service.
- `monitoring.podMonitor.enabled` creates a Prometheus Operator PodMonitor. Key metrics are in [operations](operations.md).
- Logs are JSON on stdout, and so is the audit log (`audit_file: stdout`).

## Tested in CI

The `helm` workflow lints and validates the manifests, checks that every rendered config is accepted by the gateway's own loader, then runs a kind cluster test against a mock Safe: credential injection through the proxy, request caching, a rolling restart with zero failed requests, a live ConfigMap reload with pods untouched, a throttled Safe, scale-up, PDB and metrics. It has not been run against a live BeyondTrust tenant.
