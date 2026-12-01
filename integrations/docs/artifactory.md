<!-- Generated from entries/artifactory.yaml by `go run ./tools/gen-integration-docs`. Do not edit by hand. -->

# JFrog Artifactory

> Inject an Artifactory access token for build and release automation.

| | |
|---|---|
| Vendor | JFrog |
| Category | Developer tools |
| How it works | Injecting proxy |
| Vendor documentation | <https://jfrog.com/help/> |

## What it does

Calls get the token as a Bearer credential.

## What the secret must contain

An Artifactory access token.

Fields used: `password`.

## Set it up

1. In the console open **Integrations**, find *JFrog Artifactory* and click **Use this integration**. It opens the connector form with the destination and injection already filled in.
2. Set the destination host to yours (for example `yourcompany.jfrog.io`).
3. Choose the **Safe** and the **secret** that holds the credential, and click **Test secret reference**.
4. Tick the **callers** that may use it, then **Save**.

Or save this as a file in your `connectors/` folder (equivalent to what the console writes):

```yaml
name: artifactory
match:
  host: artifactory.example.com
provider: my-safe
ref:
  path: prod/artifactory/credential
inject:
  type: bearer
callers: [my-caller]
```

The `ref` depends on the Safe type:

| Safe | `ref` |
|---|---|
| Workload Credentials | `path: prod/artifactory/credential` (folder `prod/artifactory`, secret `credential`) |
| Password Safe | `system: <system name>`, `account: <account name>` |
| Secrets Safe | `path: Apps/Integrations`, `title: <secret title>` |

## Try it

From a machine that matches an allowed caller:

```bash
curl -x http://localhost:3128 http://artifactory.example.com/artifactory/api/system/ping
```

The gateway adds the credential and connects to the destination over HTTPS. Check the **Audit** tab to see the request.

## What the gateway sends

Tested: with the secret below, the connector produces exactly this, and any credential the client supplied is removed first.

- Header `Authorization: Bearer SECRET`

## Notes

- Replace the host with your JFrog platform host.

---
[All integrations](../README.md) | [Admin guide](https://github.com/Weaverlab-xyz/Credential-Gateway/blob/main/docs/admin-guide.md) | [Getting started](https://github.com/Weaverlab-xyz/Credential-Gateway/blob/main/docs/getting-started.md)
