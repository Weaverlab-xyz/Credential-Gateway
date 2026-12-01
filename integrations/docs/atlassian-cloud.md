<!-- Generated from entries/atlassian-cloud.yaml by `go run ./tools/gen-integration-docs`. Do not edit by hand. -->

# Atlassian Cloud (Jira, Confluence)

> Inject an Atlassian account email and API token.

| | |
|---|---|
| Vendor | Atlassian |
| Category | IT service management |
| How it works | Injecting proxy |
| Vendor documentation | <https://developer.atlassian.com/cloud/jira/platform/basic-auth-for-rest-apis/> |

## What it does

Calls get HTTP Basic credentials: the account email and an API token. Works for the Jira and Confluence Cloud REST APIs on your site.

## What the secret must contain

The Atlassian account email (username) and an API token (password).

Fields used: `username`, `password`.

## Set it up

1. In the console open **Integrations**, find *Atlassian Cloud (Jira, Confluence)* and click **Use this integration**. It opens the connector form with the destination and injection already filled in.
2. Set the destination host to yours (for example `yoursite.atlassian.net`).
3. Choose the **Safe** and the **secret** that holds the credential, and click **Test secret reference**.
4. Tick the **callers** that may use it, then **Save**.

Or save this as a file in your `connectors/` folder (equivalent to what the console writes):

```yaml
name: atlassian-cloud
match:
  host: yoursite.atlassian.net
provider: my-safe
ref:
  path: prod/atlassian-cloud/credential
inject:
  type: basic
callers: [my-caller]
```

The `ref` depends on the Safe type:

| Safe | `ref` |
|---|---|
| Workload Credentials | `path: prod/atlassian-cloud/credential` (folder `prod/atlassian-cloud`, secret `credential`) |
| Password Safe | `system: <system name>`, `account: <account name>` |
| Secrets Safe | `path: Apps/Integrations`, `title: <secret title>` |

## Try it

From a machine that matches an allowed caller:

```bash
curl -x http://localhost:3128 http://yoursite.atlassian.net/rest/api/3/myself
```

The gateway adds the credential and connects to the destination over HTTPS. Check the **Audit** tab to see the request.

## What the gateway sends

Tested: with the secret below, the connector produces exactly this, and any credential the client supplied is removed first.

- Header `Authorization: Basic c3ZjLXVzZXI6U0VDUkVU`

## Notes

- Replace the host with your site. Jira REST is under /rest/api/3, Confluence under /wiki/rest/api.

---
[All integrations](../README.md) | [Admin guide](https://github.com/Weaverlab-xyz/Credential-Gateway/blob/main/docs/admin-guide.md) | [Getting started](https://github.com/Weaverlab-xyz/Credential-Gateway/blob/main/docs/getting-started.md)
