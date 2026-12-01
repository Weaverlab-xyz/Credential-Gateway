<!-- Generated from entries/jenkins.yaml by `go run ./tools/gen-integration-docs`. Do not edit by hand. -->

# Jenkins API

> Call the Jenkins remote API with a user and API token the caller never sees.

| | |
|---|---|
| Vendor | Jenkins |
| Category | Developer tools |
| How it works | Injecting proxy |
| Vendor documentation | <https://www.jenkins.io/doc/book/system-administration/authenticating-scripted-clients/> |

## What it does

Calls get HTTP Basic credentials: the user name and the user's API token.

## What the secret must contain

A Jenkins user name and that user's API token (not the password).

Fields used: `username`, `password`.

## Set it up

1. In the console open **Integrations**, find *Jenkins API* and click **Use this integration**. It opens the connector form with the destination and injection already filled in.
2. Set the destination host to yours (for example `jenkins.example.com`).
3. Choose the **Safe** and the **secret** that holds the credential, and click **Test secret reference**.
4. Tick the **callers** that may use it, then **Save**.

Or save this as a file in your `connectors/` folder (equivalent to what the console writes):

```yaml
name: jenkins
match:
  host: jenkins.example.com
provider: my-safe
ref:
  path: prod/jenkins/credential
inject:
  type: basic
callers: [my-caller]
```

The `ref` depends on the Safe type:

| Safe | `ref` |
|---|---|
| Workload Credentials | `path: prod/jenkins/credential` (folder `prod/jenkins`, secret `credential`) |
| Password Safe | `system: <system name>`, `account: <account name>` |
| Secrets Safe | `path: Apps/Integrations`, `title: <secret title>` |

## Try it

From a machine that matches an allowed caller:

```bash
curl -x http://localhost:3128 http://jenkins.example.com/api/json
```

The gateway adds the credential and connects to the destination over HTTPS. Check the **Audit** tab to see the request.

## What the gateway sends

Tested: with the secret below, the connector produces exactly this, and any credential the client supplied is removed first.

- Header `Authorization: Basic c3ZjLXVzZXI6U0VDUkVU`

## Notes

- Replace the host with your Jenkins server (add :port if it is not 443).

---
[All integrations](../README.md) | [Admin guide](https://github.com/Weaverlab-xyz/Credential-Gateway/blob/main/docs/admin-guide.md) | [Getting started](https://github.com/Weaverlab-xyz/Credential-Gateway/blob/main/docs/getting-started.md)
