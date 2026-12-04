<!-- Generated from entries/uipath-orchestrator.yaml by `go run ./tools/gen-integration-docs`. Do not edit by hand. -->

# UiPath Orchestrator

> Let UiPath Orchestrator read robot credentials from the gateway through the CCP-compatible API.

| | |
|---|---|
| Vendor | UiPath |
| Category | Automation |
| How it works | CCP-compatible API |
| Vendor documentation | <https://docs.uipath.com/orchestrator/standalone/2022.4/user-guide/cyberark-ccp-integration> |
| Status | Written from the tool's public documentation; not yet run against the gateway. |

## What it does

UiPath Orchestrator has an agentless integration with a Central Credential Provider: its credential store reads the robot's credential from the vault when the
robot runs. Point it at the gateway and the credential comes from whichever Safe you mapped (Password Safe, Secrets Safe or Workload Credentials).

## What the secret must contain

Whatever the CCP account maps to.

Fields used: `username`, `password`.

## Set it up

1. **In the gateway**, enable mutual TLS on the CCP endpoint (`ccp.client_ca`): UiPath's documentation says a client certificate (at least 2048 bits) is necessary.
   See [caller-identity.md](../../docs/caller-identity.md).
2. **In the gateway console**, open *Callers & CCP*:
   - add a **caller** for the Orchestrator servers, matched on the client certificate's common name or DNS name, plus their network range.
     (UiPath's guide identifies the certificate in CyberArk by its serial number; the gateway matches the name, not the serial number.)
   - add a **CCP account** per credential: Safe and Object mapped to a Safe and secret, with that caller ticked.
3. **In Orchestrator**, add the CyberArk CCP credential store (the settings screen differs across versions) and give it the gateway's CCP URL, the AppID and the client certificate.
4. **Check it** with the request below from the Orchestrator host, then use the credential store's own test.

## Examples

**Test from the Orchestrator host**

```bash
curl --cacert gateway-ca.pem --cert orchestrator.crt --key orchestrator.key \
  "https://gateway.example.com:8443/AIMWebService/api/Accounts?AppID=orchestrator&Safe=RPA&Object=robot-user"
```

## Notes

- Incomplete: UiPath's page covers only the CyberArk-side setup (the application, its authentication restrictions and the Safe). It does not show Orchestrator's own settings, the URL or query parameters it sends, or which response fields it reads. This entry gives the gateway side and the check command; the Orchestrator settings need to be read from your Orchestrator version's documentation. Not yet run against the gateway.
- UiPath's page lists allowed machines, operating-system user and client certificates as the CyberArk-side restrictions. The gateway matches network range and client certificate; it has no operating-system-user check.

---
[All integrations](../README.md) | [Admin guide](https://github.com/Weaverlab-xyz/Credential-Gateway/blob/main/docs/admin-guide.md) | [Getting started](https://github.com/Weaverlab-xyz/Credential-Gateway/blob/main/docs/getting-started.md)
