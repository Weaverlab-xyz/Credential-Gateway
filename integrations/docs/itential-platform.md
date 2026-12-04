<!-- Generated from entries/itential-platform.yaml by `go run ./tools/gen-integration-docs`. Do not edit by hand. -->

# Itential Platform

> Let Itential Platform resolve secret references in adapters and applications from the gateway through the CCP-compatible API.

| | |
|---|---|
| Vendor | Itential |
| Category | Automation |
| How it works | CCP-compatible API |
| Vendor documentation | <https://docs.itential.com/docs/cyberark-central-credential-provider-integration> |
| Status | Written from the tool's public documentation; not yet run against the gateway. |

## What it does

Itential Platform can replace a secret reference in an adapter or application configuration with a value read from a Central Credential Provider.
Point it at the gateway and the value comes from whichever Safe you mapped (Password Safe, Secrets Safe or Workload Credentials), so it is not stored in Itential.

## What the secret must contain

Whatever the CCP account maps to. Itential has read-only access.

Fields used: `password`.

## Set it up

1. **In the gateway**, enable mutual TLS on the CCP endpoint (`ccp.client_ca`) if you want Itential to authenticate with a client certificate, which its documentation supports.
   See [caller-identity.md](../../docs/caller-identity.md).
2. **In the gateway console**, open *Callers & CCP*:
   - add a **caller** for the Itential Platform servers: their network range and/or client certificate name (an AppID such as `itential` is only a label).
   - add a **CCP account** per secret: Safe, Object, mapped to a Safe and secret, with that caller ticked.
3. **In Itential Platform**, set the CyberArk CCP provider (properties file, environment variables or server profile; the setting names differ by method and version):
   - Secret provider: `CyberArkCcp`
   - CCP URL: `https://gateway.example.com:8443/AIMWebService`
   - Application ID: `itential`
   - CA, client certificate and key if you use mutual TLS. Leave certificate validation **on**; do not set `cyberark_allow_invalid_certificates`.
4. **Reference the secret** where the platform accepts one, in the form its documentation shows (`$SAFE_<Safe> $NAME_<Object>`), then use its connection health check (`GET /health/status`).

## Examples

**Server profile (properties.json), shape from the Itential documentation**

```json
{
  "vaultProps": {
    "secretProviderName": "CyberArkCcp",
    "cyberarkUrl": "https://gateway.example.com:8443/AIMWebService",
    "appId": "itential",
    "reasonText": "Itential Platform",
    "ca": "/etc/itential/gateway-ca.pem"
  }
}
```

**Test from the Itential server**

```bash
curl --cacert gateway-ca.pem \
  "https://gateway.example.com:8443/AIMWebService/api/Accounts?AppID=itential&Safe=Network&Object=router-admin"
```

## Notes

- Written from Itential's documentation, which gives only the base URL and the setting names; it does not show the query string or how `$SAFE_` and `$NAME_` map onto CCP parameters (presumably Safe and Object). Not yet run against the gateway.
- Itential documents CCP versions 12.6 to 14.2 and Platform 6.0.7 or later (2023.2.23 or later for the server-profile method). It also documents a Windows Server 2022 issue combining client certificates with TLS 1.3 on IIS; that is specific to CyberArk's IIS-hosted CCP, not to the gateway.
- The Reason text is recorded by the gateway in its audit log.

---
[All integrations](../README.md) | [Admin guide](https://github.com/Weaverlab-xyz/Credential-Gateway/blob/main/docs/admin-guide.md) | [Getting started](https://github.com/Weaverlab-xyz/Credential-Gateway/blob/main/docs/getting-started.md)
