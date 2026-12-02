# Limits: protecting destinations and the gateway

Rate limits for the **Safes** are covered in [operations.md](operations.md). This page is about the other direction: how much your callers may ask of the **APIs the gateway calls** and of the gateway itself. Without a limit, one runaway job can burn a vendor's whole quota, or crowd every other application out of a shared destination.

All limits fail fast. A request over a limit is refused at once with `429 Too Many Requests` and a `Retry-After` header, and is never queued, so a traffic spike cannot pile up memory or hold connections open. Limits are checked **after** the caller is authorized (a stranger cannot spend or probe them) and **before** the credential is read (a refused request costs the Safe nothing).

## Per connector

Add a `limits` block to a connector, or use the **Limits** section of the connector form in the console.

```yaml
name: github
match: {host: api.github.com}
provider: wlc
ref: {path: prod/github/token}
inject: {type: bearer}
callers: [apps]
limits:
  rps: 20              # all callers together: the destination's budget
  burst: 20
  caller_rps: 5        # each caller separately: nobody takes more than their share
  caller_burst: 10
  max_concurrent: 10   # requests in flight at once, on each gateway instance
  max_request_bytes: 1048576
```

| Field | Meaning |
|---|---|
| `rps`, `burst` | Requests per second for **all** callers together, and the bucket size. |
| `caller_rps`, `caller_burst` | The same, for each caller separately. |
| `actor_rps`, `actor_burst` | The same, for each **verified actor** behind a caller: one agent run or one pod. See below. |
| `max_concurrent` | Requests being served at once on one gateway instance. |
| `max_request_bytes` | Largest request body. A larger declared size gets `413` at once; a body that lies about its size is cut off. |

Rates are the **whole fleet's** budget. With `fleet_size: 4`, each instance admits a quarter of `rps`. Set `fleet_size` to the maximum number of instances (the Helm chart does this for you). With no `burst`, the bucket holds one second of this instance's share (at least one request).

A refused proxy request gets `429` with a plain-text message and `Retry-After`. It is recorded in the audit log with outcome `limited` and counted in the metric `ccgateway_limited_total{endpoint,connector,reason}`; the reasons are `rate`, `caller_rate`, `concurrency` and `body_size`.

## Per agent run, not just per caller

A caller is usually a *group* of workloads (every pod of a service, every run of an agent). `caller_rps` is shared by all of them, so one looping run can use up the budget of the rest. `actor_rps` gives each verified actor its own bucket: the subject of a verified identity token or the identity in a client certificate (the `actor` in the audit log, see [caller-identity.md](caller-identity.md)).

```yaml
limits:
  caller_rps: 20      # the whole group of agents
  actor_rps: 2        # but no single run more than this
```

- It uses only what the gateway **verified**. A request with no verified actor (an IP-only or shared-token caller) is not subject to the actor limit, and a header such as `X-Agent-Id` never creates one: naming yourself cannot dodge a limit, because the name is never used.
- The gateway remembers the actors that are active (at most 20,000; idle ones are forgotten after ten minutes), so a stream of short-lived runs does not use memory without bound.
- Refusals are counted in `ccgateway_limited_total` with the reason `actor_rate`.

## On the CCP endpoint

```yaml
ccp:
  caller_rate_limit_rps: 10     # each caller, whole fleet
  caller_rate_limit_burst: 20
  actor_rate_limit_rps: 2       # each verified actor (an agent run), whole fleet
  actor_rate_limit_burst: 4
```

An application that asks for credentials too often gets `429` with the error code `CCGW005` and `Retry-After`. This is separate from caching: cache hot credentials (see [caching.md](caching.md)) so most requests never reach the Safe, and limit callers so a loop in one application cannot hammer the gateway.

## Choosing numbers

- Start from the destination's published limit (or half of it) for `rps`, and divide by the number of callers that share it for `caller_rps`.
- Use `max_concurrent` for destinations that are slow or fragile.
- A limit that is too low shows up as `limited` in the audit log and in `ccgateway_limited_total`; raise it from evidence.
- Limits are per gateway instance and are reset when the configuration reloads.

See also [routing-and-safety.md](routing-and-safety.md) for method rules, header rules and what a connector may connect to.
