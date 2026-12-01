<!-- Generated from entries/hashicorp-vault-api.yaml by `go run ./tools/gen-integration-docs`. Do not edit by hand. -->

# HashiCorp Vault API

> Inject a Vault token for scripts that read from a Vault server.

| | |
|---|---|
| Vendor | HashiCorp |
| Category | Developer tools |
| How it works | Injecting proxy |
| Vendor documentation | <https://developer.hashicorp.com/vault/api-docs> |

## What it does

Calls get the token in the X-Vault-Token header.

## What the secret must contain

A Vault token (prefer a short-lived or periodic token).

Fields used: `password`.

## Set it up

1. In the console open **Integrations**, find *HashiCorp Vault API* and click **Use this integration**. It opens the connector form with the destination and injection already filled in.
2. Set the destination host to yours (for example `vault.example.com:8200`).
3. Choose the **Safe** and the **secret** that holds the credential, and click **Test secret reference**.
4. Tick the **callers** that may use it, then **Save**.

Or save this as a file in your `connectors/` folder (equivalent to what the console writes):

```yaml
name: hashicorp-vault-api
match:
  host: "vault.example.com:8200"
provider: my-safe
ref:
  path: prod/hashicorp-vault-api/credential
inject:
  type: header
  header: X-Vault-Token
callers: [my-caller]
```

The `ref` depends on the Safe type:

| Safe | `ref` |
|---|---|
| Workload Credentials | `path: prod/hashicorp-vault-api/credential` (folder `prod/hashicorp-vault-api`, secret `credential`) |
| Password Safe | `system: <system name>`, `account: <account name>` |
| Secrets Safe | `path: Apps/Integrations`, `title: <secret title>` |

## Try it

From a machine that matches an allowed caller:

```bash
curl -x http://localhost:3128 http://vault.example.com:8200/v1/sys/health
```

The gateway adds the credential and connects to the destination over HTTPS. Check the **Audit** tab to see the request.

## What the gateway sends

Tested: with the secret below, the connector produces exactly this, and any credential the client supplied is removed first.

- Header `X-Vault-Token: SECRET`

## Notes

- Use host:port exactly as clients call it; the connector matches host and port.

---
[All integrations](../README.md) | [Admin guide](https://github.com/Weaverlab-xyz/Credential-Gateway/blob/main/docs/admin-guide.md) | [Getting started](https://github.com/Weaverlab-xyz/Credential-Gateway/blob/main/docs/getting-started.md)
