<!-- Generated from entries/anthropic.yaml by `go run ./tools/gen-integration-docs`. Do not edit by hand. -->

# Anthropic API

> Let applications and agents call the Anthropic API without holding the API key.

| | |
|---|---|
| Vendor | Anthropic |
| Category | AI & LLM |
| How it works | Injecting proxy |
| Vendor documentation | <https://docs.anthropic.com/en/api/getting-started> |

## What it does

Calls to api.anthropic.com/v1 get the key in the x-api-key header.

## What the secret must contain

An Anthropic API key.

Fields used: `password`.

## Set it up

1. In the console open **Integrations**, find *Anthropic API* and click **Use this integration**. It opens the connector form with the destination and injection already filled in.
2. The destination host is already correct (`api.anthropic.com`).
3. Choose the **Safe** and the **secret** that holds the credential, and click **Test secret reference**.
4. Tick the **callers** that may use it, then **Save**.

Or save this as a file in your `connectors/` folder (equivalent to what the console writes):

```yaml
name: anthropic
match:
  host: api.anthropic.com
  path_prefix: /v1
provider: my-safe
ref:
  path: prod/anthropic/credential
inject:
  type: header
  header: x-api-key
callers: [my-caller]
```

The `ref` depends on the Safe type:

| Safe | `ref` |
|---|---|
| Workload Credentials | `path: prod/anthropic/credential` (folder `prod/anthropic`, secret `credential`) |
| Password Safe | `system: <system name>`, `account: <account name>` |
| Secrets Safe | `path: Apps/Integrations`, `title: <secret title>` |

## Try it

From a machine that matches an allowed caller:

```bash
curl -x http://localhost:3128 http://api.anthropic.com/v1/models -H "anthropic-version: 2023-06-01"
```

The gateway adds the credential and connects to the destination over HTTPS. Check the **Audit** tab to see the request.

## What the gateway sends

Tested: with the secret below, the connector produces exactly this, and any credential the client supplied is removed first.

- Header `X-Api-Key: SECRET`

## Notes

- The calling client still sends the anthropic-version header. SDKs insist on an API key: give them any placeholder; the gateway replaces the x-api-key header.
- Point the SDK at http://api.anthropic.com and set its HTTP proxy to the gateway (the gateway connects to Anthropic over HTTPS).

---
[All integrations](../README.md) | [Admin guide](https://github.com/Weaverlab-xyz/Credential-Gateway/blob/main/docs/admin-guide.md) | [Getting started](https://github.com/Weaverlab-xyz/Credential-Gateway/blob/main/docs/getting-started.md)
