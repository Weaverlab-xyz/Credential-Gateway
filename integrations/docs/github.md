<!-- Generated from entries/github.yaml by `go run ./tools/gen-integration-docs`. Do not edit by hand. -->

# GitHub API

> Give automation a GitHub token without putting it in the pipeline or script.

| | |
|---|---|
| Vendor | GitHub |
| Category | Developer tools |
| How it works | Injecting proxy |
| Vendor documentation | <https://docs.github.com/en/rest/authentication/authenticating-to-the-rest-api> |

## What it does

Calls to api.github.com get the stored token as a Bearer credential. Use a fine-grained token limited to the repositories and permissions the automation needs.

## What the secret must contain

A GitHub personal access token (fine-grained recommended) or app installation token.

Fields used: `password`.

## Set it up

1. In the console open **Integrations**, find *GitHub API* and click **Use this integration**. It opens the connector form with the destination and injection already filled in.
2. The destination host is already correct (`api.github.com`).
3. Choose the **Safe** and the **secret** that holds the credential, and click **Test secret reference**.
4. Tick the **callers** that may use it, then **Save**.

Or save this as a file in your `connectors/` folder (equivalent to what the console writes):

```yaml
name: github
match:
  host: api.github.com
provider: my-safe
ref:
  path: prod/github/credential
inject:
  type: bearer
callers: [my-caller]
```

The `ref` depends on the Safe type:

| Safe | `ref` |
|---|---|
| Workload Credentials | `path: prod/github/credential` (folder `prod/github`, secret `credential`) |
| Password Safe | `system: <system name>`, `account: <account name>` |
| Secrets Safe | `path: Apps/Integrations`, `title: <secret title>` |

## Try it

From a machine that matches an allowed caller:

```bash
curl -x http://localhost:3128 http://api.github.com/user
```

The gateway adds the credential and connects to the destination over HTTPS. Check the **Audit** tab to see the request.

## What the gateway sends

Tested: with the secret below, the connector produces exactly this, and any credential the client supplied is removed first.

- Header `Authorization: Bearer SECRET`

## Notes

- GitHub requires a User-Agent header; any HTTP client sets one.
- GitHub Enterprise Server: change the host to your server and set the path prefix to /api/v3.

---
[All integrations](../README.md) | [Admin guide](https://github.com/Weaverlab-xyz/Credential-Gateway/blob/main/docs/admin-guide.md) | [Getting started](https://github.com/Weaverlab-xyz/Credential-Gateway/blob/main/docs/getting-started.md)
