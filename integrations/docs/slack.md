<!-- Generated from entries/slack.yaml by `go run ./tools/gen-integration-docs`. Do not edit by hand. -->

# Slack Web API

> Post to Slack from automation without distributing the bot token.

| | |
|---|---|
| Vendor | Slack |
| Category | Collaboration |
| How it works | Injecting proxy |
| Vendor documentation | <https://api.slack.com/authentication> |

## What it does

Calls to slack.com/api get the bot token as a Bearer credential.

## What the secret must contain

A Slack bot (xoxb-) or user token.

Fields used: `password`.

## Set it up

1. In the console open **Integrations**, find *Slack Web API* and click **Use this integration**. It opens the connector form with the destination and injection already filled in.
2. The destination host is already correct (`slack.com`).
3. Choose the **Safe** and the **secret** that holds the credential, and click **Test secret reference**.
4. Tick the **callers** that may use it, then **Save**.

Or save this as a file in your `connectors/` folder (equivalent to what the console writes):

```yaml
name: slack
match:
  host: slack.com
  path_prefix: /api
provider: my-safe
ref:
  path: prod/slack/credential
inject:
  type: bearer
callers: [my-caller]
```

The `ref` depends on the Safe type:

| Safe | `ref` |
|---|---|
| Workload Credentials | `path: prod/slack/credential` (folder `prod/slack`, secret `credential`) |
| Password Safe | `system: <system name>`, `account: <account name>` |
| Secrets Safe | `path: Apps/Integrations`, `title: <secret title>` |

## Try it

From a machine that matches an allowed caller:

```bash
curl -x http://localhost:3128 -d "channel=C0123&text=hello" http://slack.com/api/chat.postMessage
```

The gateway adds the credential and connects to the destination over HTTPS. Check the **Audit** tab to see the request.

## What the gateway sends

Tested: with the secret below, the connector produces exactly this, and any credential the client supplied is removed first.

- Header `Authorization: Bearer SECRET`

---
[All integrations](../README.md) | [Admin guide](https://github.com/Weaverlab-xyz/Credential-Gateway/blob/main/docs/admin-guide.md) | [Getting started](https://github.com/Weaverlab-xyz/Credential-Gateway/blob/main/docs/getting-started.md)
