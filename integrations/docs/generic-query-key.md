<!-- Generated from entries/generic-query-key.yaml by `go run ./tools/gen-integration-docs`. Do not edit by hand. -->

# Any API: API key in the query string

> Template for any API that takes its key as a URL parameter such as ?api_key=.

| | |
|---|---|
| Vendor | Generic |
| Category | Generic templates |
| How it works | Injecting proxy |
| Vendor documentation | <https://github.com/Weaverlab-xyz/Credential-Gateway/blob/main/docs/admin-guide.md> |

## What it does

Use this when the service is not in the catalog. Change the parameter name to what the service expects. Prefer headers where the service allows it, since URLs are often logged.

## What the secret must contain

An API key stored in the password field.

Fields used: `password`.

## Set it up

1. In the console open **Integrations**, find *Any API: API key in the query string* and click **Use this integration**. It opens the connector form with the destination and injection already filled in.
2. Set the destination host to yours (for example `api.example.com`).
3. Choose the **Safe** and the **secret** that holds the credential, and click **Test secret reference**.
4. Tick the **callers** that may use it, then **Save**.

Or save this as a file in your `connectors/` folder (equivalent to what the console writes):

```yaml
name: generic-query-key
match:
  host: api.example.com
provider: my-safe
ref:
  path: prod/generic-query-key/credential
inject:
  type: query
  param: api_key
callers: [my-caller]
```

The `ref` depends on the Safe type:

| Safe | `ref` |
|---|---|
| Workload Credentials | `path: prod/generic-query-key/credential` (folder `prod/generic-query-key`, secret `credential`) |
| Password Safe | `system: <system name>`, `account: <account name>` |
| Secrets Safe | `path: Apps/Integrations`, `title: <secret title>` |

## Try it

From a machine that matches an allowed caller:

```bash
curl -x http://localhost:3128 http://api.example.com/data
```

The gateway adds the credential and connects to the destination over HTTPS. Check the **Audit** tab to see the request.

## What the gateway sends

Tested: with the secret below, the connector produces exactly this, and any credential the client supplied is removed first.

- Query parameter `api_key=SECRET`

## Notes

- The destination may log the URL, including the key. Prefer a header when possible.

---
[All integrations](../README.md) | [Admin guide](https://github.com/Weaverlab-xyz/Credential-Gateway/blob/main/docs/admin-guide.md) | [Getting started](https://github.com/Weaverlab-xyz/Credential-Gateway/blob/main/docs/getting-started.md)
