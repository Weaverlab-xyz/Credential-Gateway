<!-- Generated from entries/pathfinder-mcp-gateway.yaml by `go run ./tools/gen-integration-docs`. Do not edit by hand. -->

# BeyondTrust Pathfinder MCP gateway (MCP access token)

> Let agents use the Pathfinder MCP gateway without holding the MCP access token.

| | |
|---|---|
| Vendor | BeyondTrust |
| Category | AI & LLM |
| How it works | Injecting proxy |
| Vendor documentation | <https://docs.beyondtrust.com/bt-docs/docs/configure-pathfinder-mcp> |

## What it does

The Pathfinder MCP gateway lets AI agents query data across BeyondTrust products through a single endpoint. An agent authenticates
to it with an **MCP access token**, which a user creates in their Pathfinder profile and which is sent as `Authorization: Bearer MCP_...`.
That token is a standing credential that acts as the user (up to a year, until revoked), so it is a good thing to keep in a Safe and not in
an agent's configuration. Store it as a secret; the gateway adds it to the agent's requests, so the agent never holds it, every use is
in the audit log against the verified agent, and you can cut the agent off or revoke the token in one place.

## What the secret must contain

The MCP access token (it looks like MCP_ followed by letters and digits), stored in the password field. Create it in your Pathfinder profile under Manage Profile, MCP Access Tokens.

Fields used: `password`.

## Set it up

1. In the console open **Integrations**, find *BeyondTrust Pathfinder MCP gateway (MCP access token)* and click **Use this integration**. It opens the connector form with the destination and injection already filled in.
2. Set the destination host to yours (for example `the MCP gateway's host name, from your Pathfinder site`).
3. Choose the **Safe** and the **secret** that holds the credential, and click **Test secret reference**.
4. Tick the **callers** that may use it, then **Save**.

Or save this as a file in your `connectors/` folder (equivalent to what the console writes):

```yaml
name: pathfinder-mcp-gateway
match:
  host: mcp.example.com
provider: my-safe
ref:
  path: prod/pathfinder-mcp-gateway/credential
inject:
  type: bearer
callers: [my-caller]
```

The `ref` depends on the Safe type:

| Safe | `ref` |
|---|---|
| Workload Credentials | `path: prod/pathfinder-mcp-gateway/credential` (folder `prod/pathfinder-mcp-gateway`, secret `credential`) |
| Password Safe | `system: <system name>`, `account: <account name>` |
| Secrets Safe | `path: Apps/Integrations`, `title: <secret title>` |

## Try it

From a machine that matches an allowed caller:

```bash
curl -x http://localhost:3128 http://mcp.example.com/
```

The gateway adds the credential and connects to the destination over HTTPS. Check the **Audit** tab to see the request.

## What the gateway sends

Tested: with the secret below, the connector produces exactly this, and any credential the client supplied is removed first.

- Header `Authorization: Bearer SECRET`

## Notes

- Written from BeyondTrust's published page for configuring the Pathfinder MCP gateway (last updated 2026-10-02); not run against the gateway. That page describes the token and its Authorization header but does not give the endpoint's URL: use the host your Pathfinder site shows, and set the destination host above to it (and a path prefix if its address has one).
- At the time of that page the MCP gateway was an Early Access feature in the US region only, off by default (an administrator enables Platform Model Context Protocol (MCP) for the site). Check the current documentation.
- Tokens are created per user, expire after 30, 60 or 90 days or a custom date up to one year, and can be revoked at once from the profile page. They carry no scopes: what an agent can reach depends on the user and on each product's own MCP settings. Use one token (and one connector) per agent or per purpose so access and audit stay separate. When a token expires, create a new one and update the Safe secret; the agent needs no change.
- Two ways to reach it. Most MCP clients are given a URL and a header and cannot be pointed at a proxy: use the **reverse proxy** ([reverse-proxy.md](../../docs/reverse-proxy.md)) and set the client's server URL to the gateway's reverse listener (for example `https://gateway.example.com:8443/pathfinder`) with the client's own gateway token as its bearer token; add `reverse: {enabled: true, path: /pathfinder}` to this connector. A client that honors `HTTPS_PROXY` can instead use the forward proxy with HTTPS interception (`proxy.mitm`), trusting the gateway's CA. Either way the client may insist on a token being configured: give it its gateway token (reverse) or a placeholder (forward). How a given MCP client behaves differs by product: check it and try it. To let people sign in to the gateway with OIDC (Microsoft Entra ID, Okta) instead of a gateway token, see [mcp-oidc.md](../../docs/mcp-oidc.md).
- Streaming responses pass through unchanged (do not enable response-body scrubbing for this connector).

---
[All integrations](../README.md) | [Admin guide](https://github.com/Weaverlab-xyz/Credential-Gateway/blob/main/docs/admin-guide.md) | [Getting started](https://github.com/Weaverlab-xyz/Credential-Gateway/blob/main/docs/getting-started.md)
