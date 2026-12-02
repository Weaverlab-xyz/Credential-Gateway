<!-- Generated from entries/agent-framework-tool.yaml by `go run ./tools/gen-integration-docs`. Do not edit by hand. -->

# AI agent tool (Python or TypeScript): fetch a credential just in time

> An agent's tool asks the gateway for a credential when it needs one, saying who it is and why.

| | |
|---|---|
| Vendor | Generic |
| Category | AI & LLM |
| How it works | CCP-compatible API |
| Vendor documentation | <https://github.com/Weaverlab-xyz/Credential-Gateway/blob/main/docs/agents.md> |
| Status | Written from the tool's public documentation; not yet run against the gateway. |

## What it does

Agent frameworks (LangChain, LlamaIndex, CrewAI, the OpenAI and Anthropic agent SDKs, your own loop) call tools. A tool that needs a
credential can ask the gateway's CCP endpoint at the moment of use instead of reading a key from the environment. The gateway
records which workload asked and the stated reason in its audit log. Where the destination is an HTTP API, prefer the injecting
proxy (docs/agents.md): then the agent never receives the credential at all.

## What the secret must contain

Whatever the CCP account maps to. The tool receives it in Content.

Fields used: `password`.

## Set it up

1. **Give the agent an identity the gateway can verify.** Best: a short-lived identity token (a Kubernetes service-account token, a cloud identity token). See `docs/caller-identity.md`. Otherwise a shared token plus a network range.
2. **In the gateway**, add a **caller** for the agent (with `audit_claims` for the agent or run id the token carries) and a **CCP account** for the credential, with that caller ticked. For a sensitive credential add **approval** and a short **expires** window.
3. **In the tool**, send the identity token as `Authorization: Bearer`, an `X-Agent-Id` header (add the name to `audit_headers` to log it) and a `Reason` parameter. These last two are recorded as what the agent *said*; the gateway verifies only the token.
4. Use the value, then drop it: do not put it in a prompt, a log or a tool result.

## Examples

**Python**

```python
import requests

def get_credential(safe: str, obj: str, reason: str, token: str) -> str:
    r = requests.get(
        "https://gateway.example.com:8443/AIMWebService/api/Accounts",
        params={"AppID": "agents", "Safe": safe, "Object": obj, "Reason": reason},
        headers={"Authorization": f"Bearer {token}", "X-Agent-Id": "planner-3"},
        verify="gateway-ca.pem", timeout=10,
    )
    r.raise_for_status()   # 403 with CCGW006 means a person must approve first: retry after Retry-After
    return r.json()["Content"]
```

**TypeScript**

```typescript
export async function getCredential(safe: string, object: string, reason: string, token: string): Promise<string> {
  const url = new URL("https://gateway.example.com:8443/AIMWebService/api/Accounts");
  url.search = new URLSearchParams({ AppID: "agents", Safe: safe, Object: object, Reason: reason }).toString();
  const res = await fetch(url, { headers: { Authorization: `Bearer ${token}`, "X-Agent-Id": "planner-3" } });
  if (!res.ok) throw new Error(`gateway said ${res.status}`);   // 403 + CCGW006: approval pending, retry later
  return (await res.json()).Content;
}
```

## Notes

- The snippets are examples written for this catalog and have not been run against a gateway. The CCP calls they make are the ones the gateway's tests cover.
- A credential an agent receives can end up in its context or logs. For HTTP APIs, use the injecting proxy so the agent never holds it, and turn on `scrub_response_body` if the API might echo it.

---
[All integrations](../README.md) | [Admin guide](https://github.com/Weaverlab-xyz/Credential-Gateway/blob/main/docs/admin-guide.md) | [Getting started](https://github.com/Weaverlab-xyz/Credential-Gateway/blob/main/docs/getting-started.md)
