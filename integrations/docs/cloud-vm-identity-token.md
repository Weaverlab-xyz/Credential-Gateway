<!-- Generated from entries/cloud-vm-identity-token.yaml by `go run ./tools/gen-integration-docs`. Do not edit by hand. -->

# Cloud VM or container (platform identity token)

> A cloud VM or container proves who it is with the platform's identity token and fetches a credential, with no stored secret.

| | |
|---|---|
| Vendor | Generic |
| Category | Automation |
| How it works | CCP-compatible API |
| Vendor documentation | <https://cloud.google.com/compute/docs/instances/verifying-instance-identity> |
| Status | Written from the tool's public documentation; not yet run against the gateway. |

## What it does

Cloud platforms can issue a VM or container a signed identity token for an audience you choose. The gateway verifies the token
against the platform's issuer and matches the identity, so only the intended workloads fetch a credential.

## What the secret must contain

Whatever the CCP account maps to.

Fields used: `password`.

## Set it up

1. **Get the token** from the platform for the audience `ccgateway`. On Google Cloud a VM or container asks the metadata server for an identity token (below). Other clouds have an equivalent; check your provider's documentation for how to request one and which issuer and claims it uses.
2. **In the gateway**, add a **caller** with the platform's issuer and the identity you expect:

       callers:
         - name: reconcile-vm
           jwt:
             issuer: https://accounts.google.com
             audience: ccgateway
             subject: ["<the service account's unique id>"]
           audit_claims: [email]

3. Send the token to the gateway as `Authorization: Bearer`.

## Examples

**Google Cloud VM**

```bash
TOKEN=$(curl -s -H "Metadata-Flavor: Google" \
  "http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/identity?audience=ccgateway")
curl --cacert gateway-ca.pem -H "Authorization: Bearer $TOKEN" \
  "https://gateway.example.com:8443/AIMWebService/api/Accounts?AppID=reconcile&Safe=Prod&Object=db-reader"
```

## Notes

- Written from public documentation; not yet run against the gateway. The Google example is the only one given; the issuer, claim names and the subject to match must be checked in your platform's documentation. Tokens from some platforms may not be standard OpenID Connect ID tokens, in which case a shared token plus a network range, or a client certificate, is the fallback.

---
[All integrations](../README.md) | [Admin guide](https://github.com/Weaverlab-xyz/Credential-Gateway/blob/main/docs/admin-guide.md) | [Getting started](https://github.com/Weaverlab-xyz/Credential-Gateway/blob/main/docs/getting-started.md)
