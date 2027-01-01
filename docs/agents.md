# AI agents and other non-human identities

Agents, CI jobs, services and scripts are **non-human identities**: they act at machine speed, often without a person watching, and a leaked credential is as good as the identity it was issued to. The gateway is built so that such a workload can do its job **without ever holding the long-lived secret**, and so that everything it does is attributable and stoppable.

## Two ways to serve a workload

| | **Injecting proxy** (preferred) | **CCP endpoint** |
|---|---|---|
| What the workload gets | nothing: it calls the API through the gateway and the gateway adds the credential | the credential itself, in the response |
| Fits | any HTTP API (GitHub, Slack, AWS, OAuth APIs, LLM APIs, internal services) | tools that can only read a credential (databases, SSH, legacy apps) |
| If the agent is manipulated (prompt injection) | it cannot reveal a key it never saw | it can leak what it received |

Use the proxy whenever the destination is an HTTP API. Use CCP when the workload must hold the value, and then keep it short-lived, approved and logged.

## Give each workload an identity the gateway can verify

Prefer identities that expire by themselves and that you do not have to store: a Kubernetes service-account token, a cloud identity token, a CI job's token, or a client certificate. See [caller-identity.md](caller-identity.md) and the catalog entries for [Kubernetes](../integrations/docs/kubernetes-service-account.md), [GitHub Actions](../integrations/docs/github-actions-oidc.md), [cloud VMs](../integrations/docs/cloud-vm-identity-token.md) and [agent tools](../integrations/docs/agent-framework-tool.md).

## Limit what it can do

| Control | What it does | Doc |
|---|---|---|
| Per-connector `methods` | a read-only credential for GET, a separate scoped one for writes | [routing-and-safety.md](routing-and-safety.md) |
| `limits` | a per-caller and per-agent-run request rate and concurrency cap, so a looping run cannot hammer an API or a Safe, or starve its siblings | [limits.md](limits.md) |
| `not_before` / `expires` | access that ends with the job | [caller-identity.md](caller-identity.md) |
| `disabled: true` | the kill switch: refused at once, and the secrets and leases it could hold are taken back | [caller-identity.md](caller-identity.md) |
| `approval` | a person approves before a sensitive credential is handed out | [approvals.md](approvals.md) |

## Keep the credential out of the agent's reach

- **Egress guard.** A connector cannot be turned toward the gateway's own services or the cloud metadata address (`169.254.169.254`), the classic prompt-injection target. See [routing-and-safety.md](routing-and-safety.md).
- **Response scrubbing.** A response header that echoes the credential is always removed; `scrub_response_body` removes it from the body too, for APIs whose error messages might end up in a model's context.
- **Never in config.** Credentials, header values and tokens are references (an environment variable name or a file), never values; the gateway refuses a pasted secret.

## Know who did what

Each audit entry records the verified **actor** (a token's subject, the claims you choose such as an agent or run id) and, separately, what the workload **asserted** about itself (an `X-Agent-Id` header, a `Reason`). Every request has a request ID and trace ID that follow it to the destination. Refusals say why in the log (not on the wire): `denied`, `limited`, `approval_required`, `caller X is expired`. See [caller-identity.md](caller-identity.md) and [operations.md](operations.md).

## Pointing a tool at the proxy

Tools and agents that honor the standard `HTTPS_PROXY` / `HTTP_PROXY` variables can be sent through the gateway without code changes. For HTTPS destinations the gateway must intercept the connection to add the credential: turn on `proxy.mitm` with a name-constrained CA (`ccgateway gen-ca`) and make the tool trust that CA. Send the proxy credential in the proxy URL.

```powershell
$env:HTTPS_PROXY = "http://agent:<token>@gateway.example.com:3128"
$env:NODE_EXTRA_CA_CERTS = "C:\path\to\gateway-ca.pem"      # Node-based tools; other runtimes have their own setting
```

Which variables a given tool honors, how it trusts a custom CA, and whether it insists on holding an API key (many SDKs require a placeholder value; the gateway replaces the real header) differ per tool: check its documentation and try it. We have not tested specific agent products against the gateway.

## Where it stops today

- **Built-in approvals are single-instance** and need a writable console; for a fleet or the Kubernetes chart use an [external approver](approvals-servicenow.md).
- The kill switch and time windows take back cached values and revocable leases, but cannot recall a static secret an agent already copied (rotate it in the Safe) or a lease the destination cannot revoke. Short-lived credentials limit that.
- Response scrubbing buffers the response, so it is not for streaming APIs.
- **MCP.** The gateway does not govern MCP: which MCP servers an agent may use is for other tools to allow or block. It does supply credentials to the workloads involved: an MCP gateway or MCP server is an ordinary non-human caller (see [the catalog entry](../integrations/docs/mcp-gateway-caller.md)) ([caller-identity.md](caller-identity.md)). A *remote* MCP server reached over HTTP is just another API, so a connector for its host can inject its bearer token. For BeyondTrust's own Pathfinder MCP gateway, whose agents authenticate with a user-generated MCP access token, see [the catalog entry](../integrations/docs/pathfinder-mcp-gateway.md): keep the token in a Safe and let the proxy inject it, so the agent never holds it. Most MCP clients cannot be pointed at a proxy: for them use the [reverse proxy](reverse-proxy.md), which takes the client's own gateway identity at a URL and adds the upstream's token. MCP servers that run locally over stdio are not covered.
