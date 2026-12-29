# Reverse proxy: for clients that cannot use a proxy

The injecting proxy needs a client that can be pointed at an HTTP proxy. Many agent clients cannot: an MCP client, for instance, is given a **server URL and a header**, and the server it talks to may accept only a **bearer token**. The reverse proxy serves that case. The client calls the gateway's URL with *its own gateway identity*; the gateway checks who it is, takes the upstream's token from a Safe, adds it, and streams the answer back. The client never holds the upstream token.

```
MCP client ── https://gateway:8443/pathfinder/... ──►  gateway  ── https://mcp.example.com/mcp/... ──►  MCP server
              Authorization: Bearer <client's own            Authorization: Bearer <token from a Safe>
              gateway token>
```

The gateway carries the traffic and adds the credential. It does not read MCP messages, allow or block tools, or record tool names: which MCP servers and tools an agent may use is for other tools to decide (see [agents.md](agents.md)). If the upstream later supports OIDC, only how the gateway authenticates to it changes (`inject`), not this setup.

## Set it up

1. **Turn on the listener** in `config.yaml`:

```yaml
reverse:
  listen: ":8443"
  tls_cert: ./certs/server.crt
  tls_key: ./certs/server.key
  # client_ca: ./certs/clients-ca.crt   # also accept a client certificate as the caller's identity
  # allowed_origins: []                 # browser origins that may call it; none by default
  # max_stream_life: 1h                 # longest one request or stream may last (1m to 24h)
  # stream_idle_timeout: 10m            # end a request that moves no bytes for this long (30s to 24h; default off)
```

Use `insecure_http: true` instead of the certificate only in a lab, or behind a load balancer that ends TLS.

2. **Expose a connector.** Add `reverse` to a connector (an ordinary one: it names the Safe secret, the `bearer` injection and the callers that may use it):

```yaml
name: pathfinder-mcp
match:
  host: mcp.example.com
provider: wlc-prod
ref: { path: prod/pathfinder-mcp-token }
inject: { type: bearer }
callers: [research-agent]
reverse:
  enabled: true
  path: /pathfinder        # the client calls https://gateway:8443/pathfinder/...
  upstream_path: /mcp      # which the gateway sends to https://mcp.example.com/mcp/...
```

3. **Point the client at it.** Set the MCP server URL to `https://gateway:8443/pathfinder` and give it the token the gateway issued *to that client* (a `token_env` caller, an identity token, or a client certificate; see [caller-identity.md](caller-identity.md)). The client's token is checked and replaced: it is never forwarded.

## What it does

- **Only exposed connectors are reachable.** A request is routed by its path to a connector with `reverse.enabled`; the upstream host always comes from the connector, never from the client. Anything else (unknown path, unknown or unauthorized caller, a connector that is not exposed, a refused `Origin`) gets the same `403`, so a stranger learns nothing about what exists.
- **Everything the connector has still applies:** callers, `methods`, `path_prefix` (the upstream path must stay inside it), [limits](limits.md), [approval](approvals.md), cache policy, request and response header rules, and the audit log. The audit record has `mode: reverse` and the path the client asked for.
- **Streaming works.** Server-sent events and long responses are relayed as they are produced. `scrub_response_body` is refused on an exposed connector, because a scanned body cannot be a stream.
- **The kill switch reaches streams.** Revoking or disabling a caller, or its time box or token expiring, ends its open requests. Any request also ends after `max_stream_life`, and after `stream_idle_timeout` if you set it (off by default: a quiet notification stream is legitimate, and MCP clients reconnect with `Last-Event-ID`; 10m is a sensible value). `ccgateway_reverse_streams_active` and `ccgateway_reverse_streams_ended_total{reason}` show how many are open and why they ended (`completed`, `client_gone`, `idle`, `max_life`, `revoked`); the audit record names the reason.
- **The client's side of the connection is not passed on:** cookies, `Origin`, `Forwarded` and `X-Forwarded-*` are removed. `Mcp-Session-Id` and `Last-Event-ID` pass through.
- **The upstream's sign-in hints stay behind.** An upstream `WWW-Authenticate` is removed (a `401` with an OAuth discovery link would send an MCP client off to authenticate with the upstream itself), and a redirect back to the upstream is rewritten to come back through the gateway.
- **Browsers are refused by default.** A request with an `Origin` header that is not in `allowed_origins` is refused; agent clients send none. This keeps a web page from using a visitor's browser to reach the listener.

## Limits and cautions

- Not verified against a real MCP client or BeyondTrust's Pathfinder MCP gateway (its endpoint is not published; use the host your site shows). Test with your client first: how clients handle a URL, headers and a `403` differs by product.
- A request is identified once, when it starts. Revoke ends it, but a stream is authorized for its whole life up to `max_stream_life`; set it as short as your use allows.
- Behind a load balancer, turn off response buffering for the listener (the gateway asks with `X-Accel-Buffering: no`) and allow long idle connections, or streams will stall.
- Plain HTTP upstreams need `allow_plaintext`, and loopback or internal upstreams need `allow_internal_upstream`, exactly as for the forward proxy ([routing-and-safety.md](routing-and-safety.md)).
- The listener starts when the gateway starts; changing `reverse:` needs a restart (exposing or hiding a connector reloads like any connector change).

## Letting clients sign in with OIDC

If the MCP client signs in on its own (the MCP authorization flow), turn on `reverse.oauth` and `oauth: true` on the connector: the gateway then answers a client without a valid token with a `401` that says where to sign in, and serves the protected-resource metadata. The gateway still issues no tokens: it verifies the client's OIDC access token with a caller's `jwt` block and swaps in the Safe's token as before. See [mcp-oidc.md](mcp-oidc.md), which has worked examples for Microsoft Entra ID and Okta.

## When the Safe's token is rotated

Set `refresh_on_401: true` on the connector (it works on the forward proxy too). When the destination answers 401, the gateway drops its cached copy, reads the credential from the Safe again and, only if the value changed, sends the request once more. If the value is the same, the 401 goes back to the client as it is.

- The request must be replayable: no body, or a body of at most 64 KiB, which the gateway holds in memory for this. A larger body is sent once, with no retry.
- A connector refreshes at most once every 30 seconds, so a token that is simply revoked does not send every request to the Safe.
- The audit record says "credential refreshed after 401"; `ccgateway_credential_refresh_total{connector,result}` counts them.
- On Password Safe a refresh can check out a fresh release of the account; use it where that is acceptable.

## On Kubernetes

The reverse proxy, `refresh_on_401` and `stream_idle_timeout` need release 26.2.0 or later.

Turn it on in the chart (a TLS Secret is required, as for the CCP endpoint):

```yaml
gateway:
  listeners:
    reverse:
      enabled: true
      port: 8444
      streamIdleTimeout: 10m
```

The chart adds the container and Service port `reverse` and opens it in the network policy. See [kubernetes.md](kubernetes.md) for the ingress settings that server-sent events need.
