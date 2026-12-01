<!-- Generated from entries/cortex-xsoar.yaml by `go run ./tools/gen-integration-docs`. Do not edit by hand. -->

# Palo Alto Networks Cortex XSOAR

> Let Palo Alto Networks Cortex XSOAR fetch integration instances from the gateway through the CCP-compatible API.

| | |
|---|---|
| Vendor | Palo Alto Networks |
| Category | Security |
| How it works | CCP-compatible API |
| Vendor documentation | <https://marketplace.idira.pan.dev/catalog/?svc=Central+Credential+Provider+%28CCP%29> |
| Status | Written from the tool's public documentation; not yet run against the gateway. |

## What it does

Palo Alto Networks Cortex XSOAR can retrieve credentials an XSOAR integration instance uses from a CCP-style endpoint. Point it at the gateway instead and the
credential comes from whichever Safe you mapped (Password Safe, Secrets Safe or Workload Credentials),
so it is not stored in Palo Alto Networks Cortex XSOAR.

## What the secret must contain

Whatever the CCP account maps to; the tool receives the password in Content (and the account name in UserName).

Fields used: `password`.

## Set it up

1. **In the gateway console**, open *Callers & CCP*:
   - add a **caller** for the machine(s) that run Palo Alto Networks Cortex XSOAR: their network range (an AppID such as `xsoar` is only a label, never use it alone).
   - add a **CCP account**: Safe `Prod`, Object `siem-api`, mapped to a Safe and secret, with that caller ticked.
2. **In Palo Alto Networks Cortex XSOAR**, find where credentials are fetched from a CyberArk-style Central Credential Provider (the setting is named differently across products and versions). Enter:
   - the gateway's CCP base URL, for example `https://gateway.example.com:8443`
   - Application ID `xsoar`
   - Safe `Prod` and Object `siem-api`
3. **Check it** with the request below from the same machine, then trigger the tool's own test.

## Examples

**Test from the tool's machine**

```bash
curl --cacert gateway-ca.pem \
  "https://gateway.example.com:8443/AIMWebService/api/Accounts?AppID=xsoar&Safe=Prod&Object=siem-api"
```

## Notes

- If it fetches the same credential at volume, enable caching on the account so each run does not read the Safe.
- Written from the one-line description in the Idira marketplace listing, not from Palo Alto Networks Cortex XSOAR's own documentation, and not yet run against the gateway. The exact setting names, whether it needs TLS client certificates, and which CCP query fields it sends are unverified.
- The gateway answers `GET /AIMWebService/api/Accounts` with `Safe`, `Folder` and `Object` (or an `Exact` `Query`). If the tool sends other query fields, it gets `400` (CCGW003) instead of a wrong credential. Report what the tool sends so this entry can be corrected.
- The CCP endpoint must be network-reachable from where Palo Alto Networks Cortex XSOAR runs, and serve a certificate the tool trusts (or use the CA from `ccgateway init`).

---
[All integrations](../README.md) | [Admin guide](https://github.com/Weaverlab-xyz/Credential-Gateway/blob/main/docs/admin-guide.md) | [Getting started](https://github.com/Weaverlab-xyz/Credential-Gateway/blob/main/docs/getting-started.md)
