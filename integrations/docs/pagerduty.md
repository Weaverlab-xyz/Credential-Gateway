<!-- Generated from entries/pagerduty.yaml by `go run ./tools/gen-integration-docs`. Do not edit by hand. -->

# PagerDuty REST API

> Inject a PagerDuty REST API key.

| | |
|---|---|
| Vendor | PagerDuty |
| Category | Observability |
| How it works | Injecting proxy |
| Vendor documentation | <https://developer.pagerduty.com/> |

## What it does

Calls get `Authorization: Token token=<key>`.

## What the secret must contain

A PagerDuty REST API key.

Fields used: `password`.

## Set it up

1. In the console open **Integrations**, find *PagerDuty REST API* and click **Use this integration**. It opens the connector form with the destination and injection already filled in.
2. The destination host is already correct (`api.pagerduty.com`).
3. Choose the **Safe** and the **secret** that holds the credential, and click **Test secret reference**.
4. Tick the **callers** that may use it, then **Save**.

Or save this as a file in your `connectors/` folder (equivalent to what the console writes):

```yaml
name: pagerduty
match:
  host: api.pagerduty.com
provider: my-safe
ref:
  path: prod/pagerduty/credential
inject:
  type: template
  header: Authorization
  template: "Token token={{.password}}"
callers: [my-caller]
```

The `ref` depends on the Safe type:

| Safe | `ref` |
|---|---|
| Workload Credentials | `path: prod/pagerduty/credential` (folder `prod/pagerduty`, secret `credential`) |
| Password Safe | `system: <system name>`, `account: <account name>` |
| Secrets Safe | `path: Apps/Integrations`, `title: <secret title>` |

## Try it

From a machine that matches an allowed caller:

```bash
curl -x http://localhost:3128 http://api.pagerduty.com/incidents
```

The gateway adds the credential and connects to the destination over HTTPS. Check the **Audit** tab to see the request.

## What the gateway sends

Tested: with the secret below, the connector produces exactly this, and any credential the client supplied is removed first.

- Header `Authorization: Token token=SECRET`

## Notes

- PagerDuty expects an Accept header such as application/vnd.pagerduty+json;version=2; the calling client sets it.

---
[All integrations](../README.md) | [Admin guide](https://github.com/Weaverlab-xyz/Credential-Gateway/blob/main/docs/admin-guide.md) | [Getting started](https://github.com/Weaverlab-xyz/Credential-Gateway/blob/main/docs/getting-started.md)
