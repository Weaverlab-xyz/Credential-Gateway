# Operating the gateway at scale

Limits on what callers may ask of a destination (and of the gateway) are in [limits.md](limits.md).

This guide covers what you need to run several gateway instances (Kubernetes replicas, or a pair behind a load balancer) without
overloading the Safes, and to see what they are doing. Everything here is optional and off by default, and it works the same on a single
host. For caching see [caching.md](caching.md); for installing as a service see [deployment.md](deployment.md).

## Staying under the Safes' rate limits

BeyondTrust rate-limits API calls. Each gateway instance has its **own** cache, so without a budget the Safes see roughly one read per
secret per TTL **per instance**. Three things keep that bounded:

1. **Caching with change-marker checks** ([caching.md](caching.md)): after a TTL the gateway usually spends one cheap metadata call to confirm a secret is unchanged, not a full read.
2. **A budget per Safe**, split across the fleet.
3. **A cooldown** when a Safe says 429.

### The budget

```yaml
fleet_size: 6                 # how many gateway instances share the budget (use the MAXIMUM if you autoscale)

providers:
  - name: ps-prod
    type: passwordsafe
    # ...
    rate_limit_rps: 30        # the WHOLE fleet's budget for this Safe, in API calls per second
    rate_limit_burst: 10      # optional: how many calls can go at once (default: this instance's per-second share)
```

Each instance gets `rate_limit_rps / fleet_size` (here 5 calls/s). The budget is counted in **API calls**, the unit BeyondTrust limits, so a
read is weighted by how many calls it makes:

| Safe | Calls per read | Per revalidation (marker check) |
|---|---|---|
| Password Safe | about 4 (lookup, request, credential, check-in) | 1 |
| Secrets Safe | about 2 | 1 |
| Workload Credentials | 1 | 1 |

So 5 calls/s for an instance is about one Password Safe read per second, or five marker checks per second.

If a request would have to wait more than about two seconds for budget, it is **refused immediately** (it is never queued for long) with
`503 Service Unavailable` and a `Retry-After` header, so the client can back off. The refused request does not use up budget.
Leave `rate_limit_rps` empty for no budget; the cooldown below still applies.

**Sizing:** `fleet_size` is for the budget arithmetic, not a count the gateway verifies. If you autoscale from 2 to 10 replicas, set `fleet_size: 10`,
so the fleet can never exceed the budget at full scale (it will under-use it when smaller). Start from your Safe's documented limit and leave headroom for
other API users of the same registration.

### The cooldown (HTTP 429)

When a Safe answers `429`, the gateway pauses **that Safe** for the time in its `Retry-After` header (5 seconds if it gives none), plus up to 20% random
jitter so replicas do not all return at the same instant. During the pause:

- a request that can wait it out in a few seconds does, and is retried once;
- anything else gets `503` with `Retry-After` immediately, and **the Safe is not contacted at all**.

Both the proxy and the CCP endpoint answer this way, and the request is recorded in the audit log with outcome `throttled`.

## Probes, metrics and logs

Add an operations listener:

```yaml
ops:
  listen: ":8081"       # plain HTTP, no authentication, never returns a secret: keep it on a pod or admin network
```

| Path | Meaning | Use for |
|---|---|---|
| `/healthz` | the process is up (always `200 ok`) | Kubernetes **liveness** probe |
| `/readyz` | `200` when every listener is bound; `503` as soon as a stop signal arrives. With `spiffe.workload_api`, also `503` until the first SVID arrives and, if a listener uses `tls_spiffe`, while that SVID is expired | Kubernetes **readiness** probe |
| `/metrics` | Prometheus text format | scraping |

### Metrics

| Metric | Labels | Meaning |
|---|---|---|
| `ccgateway_requests_total` | `kind` (proxy, ccp), `outcome` (ok, denied, error, throttled, limited), `connector` (proxy only), `caller` (the caller's configured name; empty when the request was refused before a caller was identified) | requests handled |
| `ccgateway_request_duration_seconds` | `endpoint` (proxy, ccp), `connector` (proxy only) | histogram of time to serve a request |
| `ccgateway_upstream_responses_total` | `connector`, `class` (2xx, 3xx, 4xx, 5xx) | responses from destinations |
| `ccgateway_inflight_requests` | `endpoint` | requests being served right now |
| `ccgateway_credential_refresh_total` | `connector`, `result` (retried, unchanged, error) | forced refreshes after a 401, see [reverse-proxy.md](reverse-proxy.md) |
| `ccgateway_oauth_challenges_total` | `connector`, `reason` (no_token, invalid_token) | sign-in challenges sent to reverse-proxy clients, see [mcp-oidc.md](mcp-oidc.md) |
| `ccgateway_oauth_metadata_total` | `connector` | protected-resource metadata documents served |
| `ccgateway_reverse_streams_active` | `connector` | reverse-proxy requests open right now, see [reverse-proxy.md](reverse-proxy.md) |
| `ccgateway_reverse_streams_ended_total` | `connector`, `reason` (completed, client_gone, idle, max_life, revoked) | why reverse-proxy requests ended |
| `ccgateway_limited_total` | `endpoint`, `connector`, `reason` | requests refused by a gateway limit, see [limits.md](limits.md) |
| `ccgateway_cache_events_total` | `event`: hit, miss, revalidated, refetched, refreshed_ahead, error | cache behavior (monotonic across config reloads) |
| `ccgateway_cache_entries` | `safe` | values currently cached |
| `ccgateway_safe_limiter_events_total` | `safe`, `event`: waited, throttled, upstream_429 | rate-limit protection |
| `ccgateway_safe_cooldown_seconds` | `safe` | seconds left on a Safe-imposed pause |
| `ccgateway_config_loads_total` | `result` (ok, error) | configuration loads, including automatic reloads |
| `ccgateway_ready` | | 1 when ready for traffic (with `spiffe.workload_api`, only once the gateway's first SVID has arrived) |
| `ccgateway_spiffe_svid_expiry_timestamp_seconds` | | Unix time at which the gateway's own X.509-SVID expires; absent until one arrives. Alert if `time()` gets close to it: rotation has stopped. See [spiffe.md](spiffe.md) |
| `ccgateway_spiffe_bundle_updates_total` | `source` (workload_api, endpoint, file) | trust bundle updates received; from the Workload API only real changes to the CA set count, not SVID rotations |
| `ccgateway_build_info` | `version`, `info` | build identity |

Labels are limited to names you configured: a connector, and a caller's configured name. They never contain a secret, a credential, a network address, a certificate or a token.

Each field of an audit record is clipped (1,024 bytes, at most 32 entries per map, marked `...(clipped)`), because request text such as an AppID or a path is chosen by whoever sends the request: one huge value must not make the log unreadable. `ccgateway -verify-audit` and the console read lines of any length.

### Rotating the audit log

Rotate by **renaming** the file and then sending the gateway `SIGHUP` (`systemctl reload ccgateway`); do not use copy-and-truncate, which loses records written between the copy and the truncate and breaks the chain. On `SIGHUP` the gateway opens a new file at the same path and writes a `rotate` record first, carrying the hash of the last record of the old file. Each file then verifies on its own with `ccgateway -verify-audit`, and the `rotate` record shows where one continues the other. A file that starts at any other record (its beginning cut off) still fails verification, and an empty file is reported as not verified. Windows has no `SIGHUP` reload: stop the service, move the file, start it again. The hash chain only detects edits to what remains; forward records to a sink ([audit-sinks.md](audit-sinks.md)) to keep a copy an attacker on this host cannot rewrite.

### Forwarding the audit log

The audit log can also be sent to a SIEM or syslog collector as it is written: see [audit-sinks.md](audit-sinks.md). Metrics: `ccgateway_audit_sink_events_total{sink,result}` (sent, dropped) and `ccgateway_audit_sink_queue{sink}`; alert on a rising `dropped`.

### Request IDs and tracing

Every request has an ID. The gateway uses the caller's `X-Request-Id` when it is a sane token (letters, digits and `._:-`, up to 128 characters) and makes one otherwise. The ID is returned to the caller in the `X-Request-Id` response header (refusals included, so a caller can quote it), sent to the destination in the same header, and written to the audit log as `request_id`.

W3C trace context is carried through. A valid incoming `traceparent` keeps its trace ID and flags and gets a new span ID for the gateway's hop; `tracestate` passes through untouched. With none, a new trace starts, marked not sampled. The trace ID is in the audit log as `trace_id`. The gateway does not run a tracer or export spans.

Useful alerts: sustained `ccgateway_safe_limiter_events_total{event="upstream_429"}` (the budget is too high or something else is using the
registration), a rising `throttled` outcome (clients are being refused: raise the budget or the cache TTL), `ccgateway_config_loads_total{result="error"}`
increasing (a bad config change was rejected), and a low hit ratio in `ccgateway_cache_events_total`.

### Logs

```yaml
log_format: json         # one JSON object per line: {"time":"...","level":"info|warn|error","msg":"..."}
audit_file: stdout       # audit records as JSON lines on standard output (default: a file)
```

Logs go to **standard error** and audit records to **standard output**, so a collector can keep them apart. With `audit_file: stdout` each
process keeps its own hash chain; `ccgateway -verify-audit` accepts a file collected from the stream (it skips non-audit lines) and checks the chain. In a
container, where the disk is ephemeral, this is the recommended setting.

## Shutdown without dropping requests

```yaml
shutdown_delay: 5s       # keep serving, but report not-ready, for this long before closing (max 60s)
```

On a stop signal the gateway first turns `/readyz` to `503`, keeps serving everything that arrives for `shutdown_delay`, and only then closes
its listeners and finishes in-flight requests. That gives a load balancer or Kubernetes Service time to stop sending traffic, so a rolling restart does not
drop requests. Keep `shutdown_delay` plus the 15-second drain shorter than your platform's termination grace period (30 seconds by default in Kubernetes).
`/healthz` stays `200` while draining, so a liveness probe does not kill the pod early.

A port that cannot be opened (already in use, bad address) is a clear error at startup that names the listener and address.

## Configuration managed outside the console

```yaml
watch_config: 10s        # re-read the config file and connectors folder when they change
admin:
  read_only: true        # the console becomes a viewer
```

- `watch_config` applies a changed config **without a restart or a signal**, which is how a Kubernetes ConfigMap update reaches the pods (the kubelet
  swaps the mounted file in place). A change that fails validation is rejected **once** (logged, audited, counted in `ccgateway_config_loads_total{result="error"}`)
  and the running configuration keeps serving. Fix the file and the next change is applied. Listener addresses, certificates and the proxy CA still need a restart.
- `admin.read_only` makes the console refuse saves and deletes (HTTP 403), because an edit made on one pod's disk cannot reach the others. You can still
  browse, **Test connection**, **Test secret reference** and **Clear** the cache. Each form has a **Copy YAML** button that renders what you tried as the YAML
  to put in your ConfigMap, Helm values or Git repository.

## What each instance does on its own

Each instance keeps its own cache, rate budget and cooldown. They do not talk to each other, so one instance failing never affects the others, and there is
no shared state to run. The trade-off is that BeyondTrust sees the load of every instance; that is what the per-instance budget, the marker checks and the
cooldown are for. If you outgrow that, the next step would be a shared cache, which this gateway does not have.
