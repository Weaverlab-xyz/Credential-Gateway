<!-- Generated from entries/gitlab.yaml by `go run ./tools/gen-integration-docs`. Do not edit by hand. -->

# GitLab API

> Inject a GitLab personal, project or group access token.

| | |
|---|---|
| Vendor | GitLab |
| Category | Developer tools |
| How it works | Injecting proxy |
| Vendor documentation | <https://docs.gitlab.com/ee/api/rest/> |

## What it does

Calls get the token in the PRIVATE-TOKEN header. For a self-managed GitLab, change the host to your instance.

## What the secret must contain

A GitLab personal, project or group access token.

Fields used: `password`.

## Set it up

1. In the console open **Integrations**, find *GitLab API* and click **Use this integration**. It opens the connector form with the destination and injection already filled in.
2. Set the destination host to yours (for example `gitlab.example.com`).
3. Choose the **Safe** and the **secret** that holds the credential, and click **Test secret reference**.
4. Tick the **callers** that may use it, then **Save**.

Or save this as a file in your `connectors/` folder (equivalent to what the console writes):

```yaml
name: gitlab
match:
  host: gitlab.com
provider: my-safe
ref:
  path: prod/gitlab/credential
inject:
  type: header
  header: PRIVATE-TOKEN
callers: [my-caller]
```

The `ref` depends on the Safe type:

| Safe | `ref` |
|---|---|
| Workload Credentials | `path: prod/gitlab/credential` (folder `prod/gitlab`, secret `credential`) |
| Password Safe | `system: <system name>`, `account: <account name>` |
| Secrets Safe | `path: Apps/Integrations`, `title: <secret title>` |

## Try it

From a machine that matches an allowed caller:

```bash
curl -x http://localhost:3128 http://gitlab.com/api/v4/user
```

The gateway adds the credential and connects to the destination over HTTPS. Check the **Audit** tab to see the request.

## What the gateway sends

Tested: with the secret below, the connector produces exactly this, and any credential the client supplied is removed first.

- Header `PRIVATE-TOKEN: SECRET`

## Notes

- Self-managed GitLab: replace gitlab.com with your host name.

---
[All integrations](../README.md) | [Admin guide](https://github.com/Weaverlab-xyz/Credential-Gateway/blob/main/docs/admin-guide.md) | [Getting started](https://github.com/Weaverlab-xyz/Credential-Gateway/blob/main/docs/getting-started.md)
