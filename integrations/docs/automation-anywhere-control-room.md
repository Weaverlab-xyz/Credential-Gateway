<!-- Generated from entries/automation-anywhere-control-room.yaml by `go run ./tools/gen-integration-docs`. Do not edit by hand. -->

# Automation Anywhere Control Room

> Let Automation 360 Control Room fetch bot credentials from the gateway through the CCP-compatible API.

| | |
|---|---|
| Vendor | Automation Anywhere |
| Category | Automation |
| How it works | CCP-compatible API |
| Vendor documentation | <https://docs.automationanywhere.com/r/automation-360/integrate-control-room-cyberark-password-vault> |
| Status | Written from the tool's public documentation; not yet run against the gateway. |

## What it does

Automation 360's Control Room can keep bot credentials in an external CyberArk-style vault and fetch them through the Central Credential Provider
REST API. Point it at the gateway instead and the credential comes from whichever Safe you mapped (Password Safe, Secrets Safe or Workload Credentials),
so it is not stored in the Control Room.

## What the secret must contain

Whatever the CCP account maps to. The Control Room reads the password from Content and the user name from UserName.

Fields used: `username`, `password`.

## Set it up

1. **In the gateway**, enable mutual TLS on the CCP endpoint (`ccp.client_ca`): the Control Room's documentation requires an X.509 client certificate
   whose subject matches the Control Room's FQDN. See [caller-identity.md](../../docs/caller-identity.md).
2. **In the gateway console**, open *Callers & CCP*:
   - add a **caller** for the Control Room, matched on the client certificate's DNS name (and its network range).
   - add a **CCP account** for each credential: Safe, Object, mapped to a Safe and secret, with that caller ticked.
3. **In the Control Room**, set the external key vault values the documentation lists:
   - **CCP API vault connection URL**: the gateway's CCP URL ending in `/AIMWebService/api/Accounts?`, for example `https://gateway.example.com:8443/AIMWebService/api/Accounts?`
   - **CCP API AppID**: a label such as `AAControlRoom1` (the gateway uses it only for the audit trail).
   - The client certificate with its private key as a `.p12` file, and its passphrase.
4. Make the Control Room's operating system trust the gateway's server certificate (import the issuing CA into its truststore), as its documentation requires for any CCP.
5. **Check it** with the request below from the Control Room machine, then use the Control Room's own credential test.

## Examples

**Test from the Control Room machine (the form it sends)**

```bash
curl --cacert gateway-ca.pem --cert control-room.crt --key control-room.key \
  "https://gateway.example.com:8443/AIMWebService/api/Accounts?AppID=AAControlRoom1&Query=Safe=Billing;Object=MonthlyBilling"
```

## Notes

- Written from Automation Anywhere's documentation: it shows the `AppID` and `Query=Safe=...;Object=...` request and says the Control Room reads `Content` and `UserName`. It has not been run against the gateway. Which UI screen the settings are on is not stated there.
- Its documented example response also shows `PolicyID`, `CreationMethod`, `DeviceType` and others. The gateway returns `Content`, `UserName`, `Address`, `Name`, `Safe`, `Folder` and `PasswordChangeInProcess`; if the Control Room needs one of the others, report it.
- The gateway accepts `Query` fields `Safe`, `Folder`, `Object`, `UserName`, `Address`, `Database` and `PolicyID`. Any other field gets `400` (CCGW003) rather than a wrong credential.
- Automation 360 version 20 supports on-premises bootstrap credentials only; version 21 or later covers the rest, per the same page.

---
[All integrations](../README.md) | [Admin guide](https://github.com/Weaverlab-xyz/Credential-Gateway/blob/main/docs/admin-guide.md) | [Getting started](https://github.com/Weaverlab-xyz/Credential-Gateway/blob/main/docs/getting-started.md)
