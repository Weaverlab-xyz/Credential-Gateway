<!-- Generated from entries/digicert-trust-lifecycle-manager.yaml by `go run ./tools/gen-integration-docs`. Do not edit by hand. -->

# DigiCert Trust Lifecycle Manager

> Let DigiCert Trust Lifecycle Manager fetch the credentials its certificate workflows use from the gateway through the CCP-compatible API.

| | |
|---|---|
| Vendor | DigiCert |
| Category | Security |
| How it works | CCP-compatible API |
| Vendor documentation | <https://docs.digicert.com/en/trust-lifecycle-manager/build-your-inventory-and-ecosystem/connectors/secrets-managers/link-to-cyberark.html> |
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
3. **In DigiCert Trust Lifecycle Manager**, open *Integrations, Connectors, Add connector, Secrets manager, CyberArk* and fill in:
   - **Managing sensor**: one or more active sensors (more than one gives failover).
   - **Base URL**: the gateway's CCP address with no path, for example `https://gateway.example.com:8443`.
   - **Service path**: leave blank. The default is `AIMWebService`, which is the path the gateway serves; DigiCert appends it and `/api` to the base URL.
   - **Application ID**: for example `digicert`. The gateway uses it only as a label.
   - **Safe name**: the Safe name your CCP accounts use (DigiCert's connector holds one Safe name; accounts are then referenced by name elsewhere in DigiCert).
   - **Authentication certificate**: the sensor's client certificate, and its passphrase if it has one.
4. **In other DigiCert connectors**, reference the credential by its account name, which is the **Object** of the gateway's CCP account.
5. **Check it** with the request below from a sensor host. DigiCert's page gives no test step of its own.

## Examples

**Test from a DigiCert sensor host**

```bash
curl --cacert gateway-ca.pem --cert sensor.crt --key sensor.key \
  "https://gateway.example.com:8443/AIMWebService/api/Accounts?AppID=digicert&Safe=Certificates&Object=target-admin"
```

## Notes

- Written from DigiCert's connector page and its solution brief; not yet run against the gateway. Neither shows the exact query string the sensor sends or which response fields it reads. The test request below (`AppID`, `Safe`, `Object`) is the natural reading of a Safe name plus an account name, not a documented fact.
- DigiCert's page says the CyberArk AppID must use client-certificate authentication by certificate serial number, and that the sensors' outbound IP addresses must be in its allowed machines. On the gateway, use mutual TLS and match the caller on the certificate's name and the sensors' network ranges: the gateway does not match on a certificate serial number.
- The gateway accepts `Safe`, `Folder`, `Object`, `UserName`, `Address`, `Database` and `PolicyID`; any other field gets `400` (CCGW003). Report what the sensor sends so this entry can be corrected.
- The gateway serves the credential from its own cache when you enable caching on the account, so a rotation in the Safe reaches the sensor after the cache TTL (see caching.md).

---
[All integrations](../README.md) | [Admin guide](https://github.com/Weaverlab-xyz/Credential-Gateway/blob/main/docs/admin-guide.md) | [Getting started](https://github.com/Weaverlab-xyz/Credential-Gateway/blob/main/docs/getting-started.md)
