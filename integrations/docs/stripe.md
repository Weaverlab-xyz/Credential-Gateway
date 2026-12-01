<!-- Generated from entries/stripe.yaml by `go run ./tools/gen-integration-docs`. Do not edit by hand. -->

# Stripe API

> Inject a Stripe restricted or secret key.

| | |
|---|---|
| Vendor | Stripe |
| Category | Payments & messaging |
| How it works | Injecting proxy |
| Vendor documentation | <https://docs.stripe.com/api/authentication> |

## What it does

Calls get the key as a Bearer credential. Prefer a restricted key limited to what the automation needs.

## What the secret must contain

A Stripe restricted or secret API key.

Fields used: `password`.

## Set it up

1. In the console open **Integrations**, find *Stripe API* and click **Use this integration**. It opens the connector form with the destination and injection already filled in.
2. The destination host is already correct (`api.stripe.com`).
3. Choose the **Safe** and the **secret** that holds the credential, and click **Test secret reference**.
4. Tick the **callers** that may use it, then **Save**.

Or save this as a file in your `connectors/` folder (equivalent to what the console writes):

```yaml
name: stripe
match:
  host: api.stripe.com
provider: my-safe
ref:
  path: prod/stripe/credential
inject:
  type: bearer
callers: [my-caller]
```

The `ref` depends on the Safe type:

| Safe | `ref` |
|---|---|
| Workload Credentials | `path: prod/stripe/credential` (folder `prod/stripe`, secret `credential`) |
| Password Safe | `system: <system name>`, `account: <account name>` |
| Secrets Safe | `path: Apps/Integrations`, `title: <secret title>` |

## Try it

From a machine that matches an allowed caller:

```bash
curl -x http://localhost:3128 http://api.stripe.com/v1/balance
```

The gateway adds the credential and connects to the destination over HTTPS. Check the **Audit** tab to see the request.

## What the gateway sends

Tested: with the secret below, the connector produces exactly this, and any credential the client supplied is removed first.

- Header `Authorization: Bearer SECRET`

---
[All integrations](../README.md) | [Admin guide](https://github.com/Weaverlab-xyz/Credential-Gateway/blob/main/docs/admin-guide.md) | [Getting started](https://github.com/Weaverlab-xyz/Credential-Gateway/blob/main/docs/getting-started.md)
