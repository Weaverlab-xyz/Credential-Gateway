<!-- Generated from entries/elasticsearch.yaml by `go run ./tools/gen-integration-docs`. Do not edit by hand. -->

# Elasticsearch API

> Inject an Elasticsearch API key for scripts and services.

| | |
|---|---|
| Vendor | Elastic |
| Category | Observability |
| How it works | Injecting proxy |
| Vendor documentation | <https://www.elastic.co/guide/en/elasticsearch/reference/current/security-api-create-api-key.html> |

## What it does

Calls get `Authorization: ApiKey <key>`. Store the **encoded** API key value (the base64 of id:api_key) in the secret.

## What the secret must contain

The encoded Elasticsearch API key.

Fields used: `password`.

## Set it up

1. In the console open **Integrations**, find *Elasticsearch API* and click **Use this integration**. It opens the connector form with the destination and injection already filled in.
2. Set the destination host to yours (for example `elasticsearch.example.com:9200`).
3. Choose the **Safe** and the **secret** that holds the credential, and click **Test secret reference**.
4. Tick the **callers** that may use it, then **Save**.

Or save this as a file in your `connectors/` folder (equivalent to what the console writes):

```yaml
name: elasticsearch
match:
  host: "elasticsearch.example.com:9200"
provider: my-safe
ref:
  path: prod/elasticsearch/credential
inject:
  type: header
  header: Authorization
  prefix: "ApiKey "
callers: [my-caller]
```

The `ref` depends on the Safe type:

| Safe | `ref` |
|---|---|
| Workload Credentials | `path: prod/elasticsearch/credential` (folder `prod/elasticsearch`, secret `credential`) |
| Password Safe | `system: <system name>`, `account: <account name>` |
| Secrets Safe | `path: Apps/Integrations`, `title: <secret title>` |

## Try it

From a machine that matches an allowed caller:

```bash
curl -x http://localhost:3128 http://elasticsearch.example.com:9200/_cluster/health
```

The gateway adds the credential and connects to the destination over HTTPS. Check the **Audit** tab to see the request.

## What the gateway sends

Tested: with the secret below, the connector produces exactly this, and any credential the client supplied is removed first.

- Header `Authorization: ApiKey SECRET`

## Notes

- Use host:port exactly as clients call it.

---
[All integrations](../README.md) | [Admin guide](https://github.com/Weaverlab-xyz/Credential-Gateway/blob/main/docs/admin-guide.md) | [Getting started](https://github.com/Weaverlab-xyz/Credential-Gateway/blob/main/docs/getting-started.md)
