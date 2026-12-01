<!-- Generated from entries/grafana.yaml by `go run ./tools/gen-integration-docs`. Do not edit by hand. -->

# Grafana API

> Inject a Grafana service-account token.

| | |
|---|---|
| Vendor | Grafana Labs |
| Category | Observability |
| How it works | Injecting proxy |
| Vendor documentation | <https://grafana.com/docs/grafana/latest/developers/http_api/> |

## What it does

Calls get the service-account token as a Bearer credential.

## What the secret must contain

A Grafana service-account token.

Fields used: `password`.

## Set it up

1. In the console open **Integrations**, find *Grafana API* and click **Use this integration**. It opens the connector form with the destination and injection already filled in.
2. Set the destination host to yours (for example `yourstack.grafana.net`).
3. Choose the **Safe** and the **secret** that holds the credential, and click **Test secret reference**.
4. Tick the **callers** that may use it, then **Save**.

Or save this as a file in your `connectors/` folder (equivalent to what the console writes):

```yaml
name: grafana
match:
  host: grafana.example.com
provider: my-safe
ref:
  path: prod/grafana/credential
inject:
  type: bearer
callers: [my-caller]
```

The `ref` depends on the Safe type:

| Safe | `ref` |
|---|---|
| Workload Credentials | `path: prod/grafana/credential` (folder `prod/grafana`, secret `credential`) |
| Password Safe | `system: <system name>`, `account: <account name>` |
| Secrets Safe | `path: Apps/Integrations`, `title: <secret title>` |

## Try it

From a machine that matches an allowed caller:

```bash
curl -x http://localhost:3128 http://grafana.example.com/api/org
```

The gateway adds the credential and connects to the destination over HTTPS. Check the **Audit** tab to see the request.

## What the gateway sends

Tested: with the secret below, the connector produces exactly this, and any credential the client supplied is removed first.

- Header `Authorization: Bearer SECRET`

## Notes

- Replace the host with your Grafana host.

---
[All integrations](../README.md) | [Admin guide](https://github.com/Weaverlab-xyz/Credential-Gateway/blob/main/docs/admin-guide.md) | [Getting started](https://github.com/Weaverlab-xyz/Credential-Gateway/blob/main/docs/getting-started.md)
