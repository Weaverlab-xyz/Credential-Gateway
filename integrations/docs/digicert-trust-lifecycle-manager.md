<!-- Generated from entries/digicert-trust-lifecycle-manager.yaml by `go run ./tools/gen-integration-docs`. Do not edit by hand. -->

# DigiCert Trust Lifecycle Manager

> Let DigiCert Trust Lifecycle Manager fetch the credentials its certificate workflows use from the gateway through the CCP-compatible API.

| | |
|---|---|
| Vendor | DigiCert |
| Category | Security |
| How it works | CCP-compatible API |
| Vendor documentation | <https://www.digicert.com/content/dam/digicert/pdfs/solution-brief/digicert-tlm-and-cyberark-ccp-integration.pdf> |
| Status | Written from the tool's public documentation; not yet run against the gateway. |

## What it does

DigiCert Trust Lifecycle Manager can retrieve the privileged credentials its certificate discovery, issuance, renewal and deployment workflows need from a
CyberArk-style Central Credential Provider at run time, instead of storing passwords itself. Point it at the gateway and the credential comes from whichever
Safe you mapped (Password Safe, Secrets Safe or Workload Credentials). The call is made by a DigiCert sensor, so the sensor host is the gateway's caller.

## What the secret must contain

Whatever the CCP account maps to: the credential a certificate workflow uses to reach a target system.

Fields used: `username`, `password`.

## Set it up

1. **In the gateway**, enable mutual TLS on the CCP endpoint (`ccp.client_ca`): DigiCert describes an AppID configured for certificate-based authentication.
   See [caller-identity.md](../../docs/caller-identity.md).
2. **In the gateway console**, open *Callers & CCP*:
   - add a **caller** for each DigiCert sensor host, matched on the client certificate's name and the sensor's network range. (The AppID is only a label; never use it alone.)
     DigiCert recommends more than one sensor for high availability, so add each one.
   - add a **CCP account** per credential: Safe and Object mapped to a Safe and secret, with that caller ticked.
3. **In DigiCert Trust Lifecycle Manager**, set up the CyberArk CCP connection as DigiCert's current documentation describes (the sensor holds the connection), pointing it at the gateway's CCP URL
   with the AppID and the sensor's client certificate. This entry does not list those settings: the source below does not show them.
4. **Check it** with the request below from a sensor host, then run the connection test DigiCert provides.

## Examples

**Test from a DigiCert sensor host**

```bash
curl --cacert gateway-ca.pem --cert sensor.crt --key sensor.key \
  "https://gateway.example.com:8443/AIMWebService/api/Accounts?AppID=digicert&Safe=Certificates&Object=target-admin"
```

## Notes

- Incomplete: written from DigiCert's two-page solution brief, which is a product overview. It says a DigiCert sensor authenticates to the CCP with a certificate-based AppID and retrieves credentials when a workflow runs, and that a rotation in the vault is picked up with no reconfiguration. It does not give the settings, the request URL or query parameters, or the response fields it reads, so this entry gives the gateway side and a check command only. Not yet run against the gateway.
- Whether the sensor sends `Safe` and `Object`, a `Query`, or other parameters is unknown. The gateway accepts `Safe`, `Folder`, `Object`, `UserName`, `Address`, `Database` and `PolicyID`; any other field gets `400` (CCGW003). Report what the sensor sends so this entry can be corrected.
- The gateway serves the credential from its own cache when you enable caching on the account, so a rotation in the Safe reaches the sensor after the cache TTL (see caching.md).

---
[All integrations](../README.md) | [Admin guide](https://github.com/Weaverlab-xyz/Credential-Gateway/blob/main/docs/admin-guide.md) | [Getting started](https://github.com/Weaverlab-xyz/Credential-Gateway/blob/main/docs/getting-started.md)
