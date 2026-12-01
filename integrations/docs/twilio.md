<!-- Generated from entries/twilio.yaml by `go run ./tools/gen-integration-docs`. Do not edit by hand. -->

# Twilio REST API

> Inject a Twilio Account SID and Auth Token.

| | |
|---|---|
| Vendor | Twilio |
| Category | Payments & messaging |
| How it works | Injecting proxy |
| Vendor documentation | <https://www.twilio.com/docs/usage/api> |

## What it does

Calls get HTTP Basic credentials: the Account SID (username) and Auth Token (password).

## What the secret must contain

The Twilio Account SID (username) and Auth Token or API key secret (password).

Fields used: `username`, `password`.

## Set it up

1. In the console open **Integrations**, find *Twilio REST API* and click **Use this integration**. It opens the connector form with the destination and injection already filled in.
2. The destination host is already correct (`api.twilio.com`).
3. Choose the **Safe** and the **secret** that holds the credential, and click **Test secret reference**.
4. Tick the **callers** that may use it, then **Save**.

Or save this as a file in your `connectors/` folder (equivalent to what the console writes):

```yaml
name: twilio
match:
  host: api.twilio.com
provider: my-safe
ref:
  path: prod/twilio/credential
inject:
  type: basic
callers: [my-caller]
```

The `ref` depends on the Safe type:

| Safe | `ref` |
|---|---|
| Workload Credentials | `path: prod/twilio/credential` (folder `prod/twilio`, secret `credential`) |
| Password Safe | `system: <system name>`, `account: <account name>` |
| Secrets Safe | `path: Apps/Integrations`, `title: <secret title>` |

## Try it

From a machine that matches an allowed caller:

```bash
curl -x http://localhost:3128 http://api.twilio.com/2010-04-01/Accounts.json
```

The gateway adds the credential and connects to the destination over HTTPS. Check the **Audit** tab to see the request.

## What the gateway sends

Tested: with the secret below, the connector produces exactly this, and any credential the client supplied is removed first.

- Header `Authorization: Basic c3ZjLXVzZXI6U0VDUkVU`

---
[All integrations](../README.md) | [Admin guide](https://github.com/Weaverlab-xyz/Credential-Gateway/blob/main/docs/admin-guide.md) | [Getting started](https://github.com/Weaverlab-xyz/Credential-Gateway/blob/main/docs/getting-started.md)
