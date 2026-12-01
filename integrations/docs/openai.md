<!-- Generated from entries/openai.yaml by `go run ./tools/gen-integration-docs`. Do not edit by hand. -->

# OpenAI API

> Let applications and agents call OpenAI without holding the API key.

| | |
|---|---|
| Vendor | OpenAI |
| Category | AI & LLM |
| How it works | Injecting proxy |
| Vendor documentation | <https://platform.openai.com/docs/api-reference/authentication> |

## What it does

Calls to api.openai.com/v1 get the key as a Bearer credential.

## What the secret must contain

An OpenAI API key.

Fields used: `password`.

## Set it up

1. In the console open **Integrations**, find *OpenAI API* and click **Use this integration**. It opens the connector form with the destination and injection already filled in.
2. The destination host is already correct (`api.openai.com`).
3. Choose the **Safe** and the **secret** that holds the credential, and click **Test secret reference**.
4. Tick the **callers** that may use it, then **Save**.

Or save this as a file in your `connectors/` folder (equivalent to what the console writes):

```yaml
name: openai
match:
  host: api.openai.com
  path_prefix: /v1
provider: my-safe
ref:
  path: prod/openai/credential
inject:
  type: bearer
callers: [my-caller]
```

The `ref` depends on the Safe type:

| Safe | `ref` |
|---|---|
| Workload Credentials | `path: prod/openai/credential` (folder `prod/openai`, secret `credential`) |
| Password Safe | `system: <system name>`, `account: <account name>` |
| Secrets Safe | `path: Apps/Integrations`, `title: <secret title>` |

## Try it

From a machine that matches an allowed caller:

```bash
curl -x http://localhost:3128 http://api.openai.com/v1/models
```

The gateway adds the credential and connects to the destination over HTTPS. Check the **Audit** tab to see the request.

## What the gateway sends

Tested: with the secret below, the connector produces exactly this, and any credential the client supplied is removed first.

- Header `Authorization: Bearer SECRET`

## Notes

- SDKs insist on an API key: give them any placeholder. The gateway removes the client's Authorization header and injects the real key.
- Point the SDK at http://api.openai.com/v1 and set its HTTP proxy to the gateway (the gateway connects to OpenAI over HTTPS).

---
[All integrations](../README.md) | [Admin guide](https://github.com/Weaverlab-xyz/Credential-Gateway/blob/main/docs/admin-guide.md) | [Getting started](https://github.com/Weaverlab-xyz/Credential-Gateway/blob/main/docs/getting-started.md)
