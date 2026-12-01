<!-- Generated from entries/servicenow.yaml by `go run ./tools/gen-integration-docs`. Do not edit by hand. -->

# ServiceNow REST API

> Call a ServiceNow instance with an integration user without handing out its password.

| | |
|---|---|
| Vendor | ServiceNow |
| Category | IT service management |
| How it works | Injecting proxy |
| Vendor documentation | <https://developer.servicenow.com/> |

## What it does

Calls get HTTP Basic credentials for the integration user.

## What the secret must contain

A ServiceNow integration user name and password.

Fields used: `username`, `password`.

## Set it up

1. In the console open **Integrations**, find *ServiceNow REST API* and click **Use this integration**. It opens the connector form with the destination and injection already filled in.
2. Set the destination host to yours (for example `yourinstance.service-now.com`).
3. Choose the **Safe** and the **secret** that holds the credential, and click **Test secret reference**.
4. Tick the **callers** that may use it, then **Save**.

Or save this as a file in your `connectors/` folder (equivalent to what the console writes):

```yaml
name: servicenow
match:
  host: yourinstance.service-now.com
provider: my-safe
ref:
  path: prod/servicenow/credential
inject:
  type: basic
callers: [my-caller]
```

The `ref` depends on the Safe type:

| Safe | `ref` |
|---|---|
| Workload Credentials | `path: prod/servicenow/credential` (folder `prod/servicenow`, secret `credential`) |
| Password Safe | `system: <system name>`, `account: <account name>` |
| Secrets Safe | `path: Apps/Integrations`, `title: <secret title>` |

## Try it

From a machine that matches an allowed caller:

```bash
curl -x http://localhost:3128 http://yourinstance.service-now.com/api/now/table/incident?sysparm_limit=1
```

The gateway adds the credential and connects to the destination over HTTPS. Check the **Audit** tab to see the request.

## What the gateway sends

Tested: with the secret below, the connector produces exactly this, and any credential the client supplied is removed first.

- Header `Authorization: Basic c3ZjLXVzZXI6U0VDUkVU`

## Notes

- Replace the host with your instance. Prefer a dedicated integration user with least privilege.

---
[All integrations](../README.md) | [Admin guide](https://github.com/Weaverlab-xyz/Credential-Gateway/blob/main/docs/admin-guide.md) | [Getting started](https://github.com/Weaverlab-xyz/Credential-Gateway/blob/main/docs/getting-started.md)
