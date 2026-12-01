<!-- Generated from entries/splunk-hec.yaml by `go run ./tools/gen-integration-docs`. Do not edit by hand. -->

# Splunk HTTP Event Collector

> Send events to Splunk HEC without distributing the HEC token.

| | |
|---|---|
| Vendor | Splunk |
| Category | Observability |
| How it works | Injecting proxy |
| Vendor documentation | <https://docs.splunk.com/Documentation/Splunk/latest/Data/UsetheHTTPEventCollector> |

## What it does

Calls to the HEC endpoint get the token as `Authorization: Splunk <token>`.

## What the secret must contain

A Splunk HEC token.

Fields used: `password`.

## Set it up

1. In the console open **Integrations**, find *Splunk HTTP Event Collector* and click **Use this integration**. It opens the connector form with the destination and injection already filled in.
2. Set the destination host to yours (for example `splunk.example.com:8088`).
3. Choose the **Safe** and the **secret** that holds the credential, and click **Test secret reference**.
4. Tick the **callers** that may use it, then **Save**.

Or save this as a file in your `connectors/` folder (equivalent to what the console writes):

```yaml
name: splunk-hec
match:
  host: "splunk.example.com:8088"
  path_prefix: /services/collector
provider: my-safe
ref:
  path: prod/splunk-hec/credential
inject:
  type: header
  header: Authorization
  prefix: "Splunk "
callers: [my-caller]
```

The `ref` depends on the Safe type:

| Safe | `ref` |
|---|---|
| Workload Credentials | `path: prod/splunk-hec/credential` (folder `prod/splunk-hec`, secret `credential`) |
| Password Safe | `system: <system name>`, `account: <account name>` |
| Secrets Safe | `path: Apps/Integrations`, `title: <secret title>` |

## Try it

From a machine that matches an allowed caller:

```bash
curl -x http://localhost:3128 -d '{"event":"hello"}' http://splunk.example.com:8088/services/collector
```

The gateway adds the credential and connects to the destination over HTTPS. Check the **Audit** tab to see the request.

## What the gateway sends

Tested: with the secret below, the connector produces exactly this, and any credential the client supplied is removed first.

- Header `Authorization: Splunk SECRET`

## Notes

- Splunk often uses a private CA: set the CA bundle on the Safe or trust it on the gateway host.
- Use host:port exactly as clients call it (the default HEC port is 8088).

---
[All integrations](../README.md) | [Admin guide](https://github.com/Weaverlab-xyz/Credential-Gateway/blob/main/docs/admin-guide.md) | [Getting started](https://github.com/Weaverlab-xyz/Credential-Gateway/blob/main/docs/getting-started.md)
