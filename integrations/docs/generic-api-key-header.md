<!-- Generated from entries/generic-api-key-header.yaml by `go run ./tools/gen-integration-docs`. Do not edit by hand. -->

# Any API: API key in a header

> Template for any API that takes its key in a custom header such as X-Api-Key.

| | |
|---|---|
| Vendor | Generic |
| Category | Generic templates |
| How it works | Injecting proxy |
| Vendor documentation | <https://github.com/Weaverlab-xyz/Credential-Gateway/blob/main/docs/admin-guide.md> |

## What it does

Use this when the service is not in the catalog. Change the header name to what the service expects.

## What the secret must contain

An API key stored in the password field.

Fields used: `password`.

## Set it up

1. In the console open **Integrations**, find *Any API: API key in a header* and click **Use this integration**. It opens the connector form with the destination and injection already filled in.
2. Set the destination host to yours (for example `api.example.com`).
3. Choose the **Safe** and the **secret** that holds the credential, and click **Test secret reference**.
4. Tick the **callers** that may use it, then **Save**.

Or save this as a file in your `connectors/` folder (equivalent to what the console writes):

```yaml
name: generic-api-key-header
match:
  host: api.example.com
provider: my-safe
ref:
  path: prod/generic-api-key-header/credential
inject:
  type: header
  header: X-Api-Key
callers: [my-caller]
```

The `ref` depends on the Safe type:

| Safe | `ref` |
|---|---|
| Workload Credentials | `path: prod/generic-api-key-header/credential` (folder `prod/generic-api-key-header`, secret `credential`) |
| Password Safe | `system: <system name>`, `account: <account name>` |
| Secrets Safe | `path: Apps/Integrations`, `title: <secret title>` |

## Try it

From a machine that matches an allowed caller:

```bash
curl -x http://localhost:3128 http://api.example.com/
```

The gateway adds the credential and connects to the destination over HTTPS. Check the **Audit** tab to see the request.

## What the gateway sends

Tested: with the secret below, the connector produces exactly this, and any credential the client supplied is removed first.

- Header `X-Api-Key: SECRET`

---
[All integrations](../README.md) | [Admin guide](https://github.com/Weaverlab-xyz/Credential-Gateway/blob/main/docs/admin-guide.md) | [Getting started](https://github.com/Weaverlab-xyz/Credential-Gateway/blob/main/docs/getting-started.md)
