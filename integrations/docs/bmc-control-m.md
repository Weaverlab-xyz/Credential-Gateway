<!-- Generated from entries/bmc-control-m.yaml by `go run ./tools/gen-integration-docs`. Do not edit by hand. -->

# BMC Control-M

> Let Control-M fetch job credentials from the gateway through the CCP-compatible API (REST mode).

| | |
|---|---|
| Vendor | BMC |
| Category | Automation |
| How it works | CCP-compatible API |
| Vendor documentation | <https://documents.bmc.com/supportu/controlm-saas/en-US/Documentation/CyberArk_setup.htm> |
| Status | Written from the tool's public documentation; not yet run against the gateway. |

## What it does

Control-M can read the passwords its jobs and connection profiles use from an external vault. Its CyberArk integration has an SDK mode and a REST mode
that calls a Central Credential Provider. Choose REST mode and point it at the gateway, and the credential comes from whichever Safe you mapped
(Password Safe, Secrets Safe or Workload Credentials).

## What the secret must contain

Whatever the CCP account maps to; Control-M asks for the account by Safe, Folder and Account (the object name).

Fields used: `username`, `password`.

## Set it up

1. **In the gateway console**, open *Callers & CCP*:
   - add a **caller** for the Control-M agent host: its network range (and, if you enable mutual TLS on the CCP endpoint, its client certificate's name).
     The AppID Control-M sends is only a label; never use it alone.
   - add a **CCP account** per credential: Safe, Object (Control-M calls this the **Account**), mapped to a Safe and secret, with that caller ticked.
2. **On the Control-M agent**, configure the vault with the Vault Configuration utility in `<AGENT_HOME>/ctm/cm/vault_cfg/` (commands below):
   - `provider.name=cyberark` and `communication.type=REST`.
   - `cyberark.<APPID>.endpoint`: the gateway's CCP address.
   - If the CCP endpoint uses mutual TLS, the `cyberark.<APPID>.client.certificate.*` settings; otherwise leave them out.
   - Set `cyberark.<APPID>.os.user.authentication` to `false`: the gateway has no operating-system-user check.
   - A truststore that contains the CA that issued the gateway's certificate, and `cyberark.rest.disable.trustall=true` so the server certificate is actually validated.
3. **In the connection profile or Run as User definition**, choose *Use External Vault* with Vault Integration `CyberArk Vault`, and fill in AppID, Safe, Folder (optional, default `Root`), Account and an optional Reason.
4. **Check it** with `vault-cfg test` and the request below.

## Examples

**Agent configuration (replace APPID, the endpoint and the file names)**

```bash
./vault-cfg.sh config update -p=provider.name -v=cyberark
./vault-cfg.sh config update -p=communication.type -v=REST
./vault-cfg.sh config update -p=cyberark.APPID.endpoint -v=https://gateway.example.com:8443/AIMWebService
./vault-cfg.sh config update -p=cyberark.APPID.os.user.authentication -v=false
./vault-cfg.sh config update -p=truststore.name -v=gateway-ca.p12
./vault-cfg.sh config update -p=cyberark.rest.disable.trustall -v=true
```

**Test from the agent host (the request it makes for Safe, Folder, Account)**

```bash
curl --cacert gateway-ca.pem \
  "https://gateway.example.com:8443/AIMWebService/api/Accounts?AppID=APPID&Safe=Prod&Folder=Root&Object=db-reader"
```

## Notes

- Written from BMC's documentation, which names the settings but not the exact URL path or query keys on the wire. The endpoint value above (ending in `/AIMWebService`) is a best reading, and the entry has not been run against the gateway. If REST mode needs a different form, report it.
- Query-based mode sends `AppID` and a `Query` of semicolon-separated `property=value` pairs that must name a single secret in exact format. The gateway accepts `Safe`, `Folder`, `Object`, `UserName`, `Address`, `Database` and `PolicyID`; any other property, such as `title` or a custom attribute, gets `400` (CCGW003).
- BMC says REST mode needs Control-M 9.0.22 or later and a CyberArk CCP of version 12.1 or later. Whether Control-M checks the CCP's version is not stated.
- Control-M retries when an account is marked as changing its password. The gateway only reads Safes and always reports `PasswordChangeInProcess: false`.

---
[All integrations](../README.md) | [Admin guide](https://github.com/Weaverlab-xyz/Credential-Gateway/blob/main/docs/admin-guide.md) | [Getting started](https://github.com/Weaverlab-xyz/Credential-Gateway/blob/main/docs/getting-started.md)
