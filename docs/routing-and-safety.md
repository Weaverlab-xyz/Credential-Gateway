# Routing, request shaping and egress safety

What a connector matches, what it does to the request and response, and what it refuses to connect to. All fields are in the connector's YAML (or the connector form in the console).

## Match by method

```yaml
name: github-read
match:
  host: api.github.com
  path_prefix: /repos
  methods: [GET, HEAD]
provider: wlc
ref: {path: prod/github/read-token}
inject: {type: bearer}
callers: [apps]
```

`methods` limits the connector to those HTTP methods (GET, HEAD, POST, PUT, PATCH, DELETE, OPTIONS; empty means any). A request with another method matches nothing and gets the same `403` as any unknown destination.

Two connectors for the same host and path can **split by method and use different credentials**, for example a read-only token for GET and a narrower-scoped write token for POST:

```yaml
# read.yaml
name: api-read
match: {host: api.example.com, methods: [GET, HEAD]}
...
# write.yaml
name: api-write
match: {host: api.example.com, methods: [POST, PUT, PATCH, DELETE]}
...
```

`path_prefix` matches on a path-segment boundary: `/v1` covers `/v1` and `/v1/users` but not `/v10` or `/v1evil` (end the prefix with `/` to cover only what is below it). A request path with a `.` or `..` segment (including `%2e%2e`) is refused with `400`, because the destination would resolve it and could end up outside the prefix the credential was scoped to.

Rules: the longest matching `path_prefix` wins; on the same path a connector that names methods beats one that allows any; two connectors that would claim the same requests (same host and path, with overlapping methods, or both open to any) are refused when the configuration loads, so the answer never depends on file order.

## Shape the request

```yaml
request_headers:
  set: {X-Team: billing, Accept: application/json}   # replaces whatever the client sent
  remove: [Cookie, X-Forwarded-For]
```

These run **before** the credential is injected, so nothing configured here can override or capture it. Configuration cannot set credential headers (anything with auth, token, secret, password, api-key, cookie, session or signature in the name) or headers the HTTP layer owns (Host, Content-Length, Connection, `Proxy-*`): credentials come from a Safe through `inject`, never from a config file.

## Shape the response

```yaml
strip_response_headers: [Server, X-Powered-By]
```

Removes those headers from the destination's response. Independently of that list, **a response header whose value contains the credential the gateway just injected is always removed**. Some APIs echo the key back in a debug or error header; the gateway never passes that on to the caller. Credentials shorter than six characters are not scanned for (a short substring would remove harmless headers). The removal is noted in the audit log's detail for that request. Response bodies are not scanned.

### Scrub the response body too

```yaml
scrub_response_body: true     # off by default
scrub_max_bytes: 2097152      # default 2 MiB
```

For destinations (or agents) where an echoed credential would be a real exposure, such as an agent that would put an error message into a model's context, the gateway also removes the credential from the response **body**: as is, URL-encoded, and base64 (standard and URL-safe). The replacement is `[REDACTED]`. To do this the whole response is held in memory and scanned, so:

- it is **not streamed** (do not use it for server-sent events or large downloads);
- a response larger than `scrub_max_bytes` is **refused with `502`** instead of being passed on unscanned;
- `Content-Length` is corrected and validators such as `ETag` that described the original body are dropped;
- the audit log notes how many times the credential was found.

It catches a credential echoed as sent. It cannot catch one the destination transforms in some other way (hashed, split across fields, truncated).

## Egress safety: where a connector may connect

By default the gateway refuses to connect to **loopback, link-local, multicast and unspecified addresses, and the well-known cloud metadata addresses** (including `169.254.169.254`). The check is made on the address the connection is actually going to, after DNS, so a hostname that points (or is later re-pointed) at one of these is refused too. This stops a connector from being turned against the gateway's own console and ops port, or the instance metadata service that hands out cloud credentials. Ordinary private ranges (10/8, 172.16/12, 192.168/16, fc00::/7) are **allowed**, because internal APIs are what many connectors front.

A refused request gets `502 upstream unreachable`, and the audit log says why. If a destination really is on one of those addresses (a lab, a sidecar), opt in per connector:

```yaml
allow_internal_upstream: true
```

> **Upgrading:** a connector that targets `localhost`, `127.0.0.1` or another loopback address stops working until you add `allow_internal_upstream: true` to it.

This guard covers the destinations of connectors. The Safes' own base URLs are set by the operator and are not checked.
