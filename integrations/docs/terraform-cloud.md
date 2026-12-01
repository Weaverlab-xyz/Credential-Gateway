<!-- Generated from entries/terraform-cloud.yaml by `go run ./tools/gen-integration-docs`. Do not edit by hand. -->

# HCP Terraform / Terraform Enterprise API

> Inject a Terraform API token for automation that drives runs and workspaces.

| | |
|---|---|
| Vendor | HashiCorp |
| Category | Developer tools |
| How it works | Injecting proxy |
| Vendor documentation | <https://developer.hashicorp.com/terraform/cloud-docs/api-docs> |

## What it does

Calls to the Terraform API get the token as a Bearer credential.

## What the secret must contain

An HCP Terraform / Terraform Enterprise team or user API token.

Fields used: `password`.

## Set it up

1. In the console open **Integrations**, find *HCP Terraform / Terraform Enterprise API* and click **Use this integration**. It opens the connector form with the destination and injection already filled in.
2. Set the destination host to yours (for example `app.terraform.io`).
3. Choose the **Safe** and the **secret** that holds the credential, and click **Test secret reference**.
4. Tick the **callers** that may use it, then **Save**.

Or save this as a file in your `connectors/` folder (equivalent to what the console writes):

```yaml
name: terraform-cloud
match:
  host: app.terraform.io
provider: my-safe
ref:
  path: prod/terraform-cloud/credential
inject:
  type: bearer
callers: [my-caller]
```

The `ref` depends on the Safe type:

| Safe | `ref` |
|---|---|
| Workload Credentials | `path: prod/terraform-cloud/credential` (folder `prod/terraform-cloud`, secret `credential`) |
| Password Safe | `system: <system name>`, `account: <account name>` |
| Secrets Safe | `path: Apps/Integrations`, `title: <secret title>` |

## Try it

From a machine that matches an allowed caller:

```bash
curl -x http://localhost:3128 http://app.terraform.io/api/v2/account/details
```

The gateway adds the credential and connects to the destination over HTTPS. Check the **Audit** tab to see the request.

## What the gateway sends

Tested: with the secret below, the connector produces exactly this, and any credential the client supplied is removed first.

- Header `Authorization: Bearer SECRET`

## Notes

- Terraform Enterprise: use your own host name.

---
[All integrations](../README.md) | [Admin guide](https://github.com/Weaverlab-xyz/Credential-Gateway/blob/main/docs/admin-guide.md) | [Getting started](https://github.com/Weaverlab-xyz/Credential-Gateway/blob/main/docs/getting-started.md)
