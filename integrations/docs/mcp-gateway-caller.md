<!-- Generated from entries/mcp-gateway-caller.yaml by `go run ./tools/gen-integration-docs`. Do not edit by hand. -->

# MCP gateway or MCP server (as a caller of the gateway)

> An MCP gateway or MCP server gets the credentials its tools need from the gateway, with its own identity and, optionally, the identity of the agent it speaks for.

| | |
|---|---|
| Vendor | Generic |
| Category | AI & LLM |
| How it works | CCP-compatible API |
| Vendor documentation | <https://github.com/Weaverlab-xyz/Credential-Gateway/blob/main/docs/agents.md> |
| Status | Written from the tool's public documentation; not yet run against the gateway. |

## What it does

An MCP gateway or MCP server is a non-human workload that holds, or needs, many credentials: one for each API its tools call. The
Credential Gateway can be where those come from, so they are not left as standing secrets in environment variables or config files.
This is about supplying credentials to it, not about deciding which MCP servers an agent may use (other tools do that).
For the token an agent uses to reach BeyondTrust's Pathfinder MCP gateway itself, see the **Pathfinder MCP gateway** entry.

## What the secret must contain

Whatever the CCP account or connector maps to: the credential one of the MCP server's tools needs.

Fields used: `password`.

## Set it up

1. **Give the MCP gateway or server an identity the gateway can verify.** In order of preference: a short-lived identity token (a Kubernetes service-account token or a cloud identity token), a client certificate, a shared token. See `docs/caller-identity.md`. Check what yours can present: that decides which of these you can use.
2. **Choose how it gets credentials.**
   - *Through the injecting proxy* (preferred for HTTP APIs): add a connector for each API the tools call, and point the MCP server's outbound traffic at the gateway's proxy (the standard `HTTPS_PROXY` setting, if it honors one). The server never holds the key.
   - *Through the CCP endpoint*: the tool asks for the credential at the moment it needs it, as in the **AI agent tool** entry, and drops it afterwards.
3. **Attribute the agent, not only the gateway.** If your identity provider can issue delegation tokens (RFC 8693 token exchange with an actor), have the MCP gateway present one per agent or request. Then the audit log, per-run limits and approvals follow the agent, and you can require that only the MCP gateway may speak for it:

       callers:
         - name: agents-via-mcp-gateway
           jwt:
             issuer: https://login.example.com
             audience: ccgateway
             subject_prefix: ["agent:"]
             act_subject: ["mcp-gateway-1"]
           audit_claims: [run_id]

4. For sensitive credentials add an **approval** and a short **expires** window to the caller; a **kill switch** (`disabled: true`) takes back its cached secrets and leases at once.

## Examples

**Proxy settings for an MCP server process**

```bash
# the credential is injected by the gateway; the MCP server only needs to send its requests through it
export HTTPS_PROXY="http://mcp-gw:${GATEWAY_PROXY_TOKEN}@gateway.example.com:3128"
export NODE_EXTRA_CA_CERTS=/etc/ssl/gateway-ca.pem   # Node-based servers; other runtimes have their own setting
```

## Notes

- Written from the gateway's own documentation and general knowledge of MCP deployments; not run against any particular MCP gateway or server. Which identity a given MCP gateway can present, whether it honors a proxy setting, and whether it can obtain delegation tokens differ by product: check its documentation.
- The gateway does not allow or block MCP servers or tools. Use your MCP governance tooling for that; this entry only covers supplying credentials.

---
[All integrations](../README.md) | [Admin guide](https://github.com/Weaverlab-xyz/Credential-Gateway/blob/main/docs/admin-guide.md) | [Getting started](https://github.com/Weaverlab-xyz/Credential-Gateway/blob/main/docs/getting-started.md)
