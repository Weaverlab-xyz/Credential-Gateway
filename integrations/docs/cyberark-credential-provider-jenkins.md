<!-- Generated from entries/cyberark-credential-provider-jenkins.yaml by `go run ./tools/gen-integration-docs`. Do not edit by hand. -->

# CloudBees CI / Jenkins CyberArk Credential Provider plugin

> Let the Jenkins CyberArk Credential Provider plugin serve Jenkins credentials from the gateway through the CCP-compatible API.

| | |
|---|---|
| Vendor | CloudBees |
| Category | Developer tools |
| How it works | CCP-compatible API |
| Vendor documentation | <https://docs.cloudbees.com/docs/cloudbees-ci/latest/secure/cyberark> |
| Status | Written from the tool's public documentation; not yet run against the gateway. |

## What it does

The CyberArk Credential Provider plugin makes credentials held in a CyberArk-style vault appear as ordinary Jenkins credentials, fetched when a job uses them.
Point it at the gateway and they come from whichever Safe you mapped (Password Safe, Secrets Safe or Workload Credentials). This is different from the
pipeline-step approach (the "Jenkins pipeline" entry): here the credentials look like normal Jenkins credentials and no pipeline change is needed.

## What the secret must contain

A Username with password credential: the plugin supports only that kind. The CCP account's secret must give the user name and the password.

Fields used: `username`, `password`.

## Set it up

1. **In the gateway**, enable mutual TLS on the CCP endpoint (`ccp.client_ca`): the plugin recommends client-certificate authentication. See [caller-identity.md](../../docs/caller-identity.md).
2. **In the gateway console**, open *Callers & CCP*:
   - add a **caller** for the Jenkins controller, matched on its client certificate's name (and network range).
   - add a **CCP account** per credential: Safe and Object mapped to a Safe and secret, with that caller ticked.
3. **In Jenkins**, open *Manage Jenkins, Configure Credential Providers* and set:
   - **AIM server URL**: `https://gateway.example.com:8443/AIMWebService/api/Accounts`
   - **AIM server authentication**: *Client certificate*, with the controller's certificate and key.
   - **AIM server verification**: the gateway's certificate or CA, matched explicitly (not the JVM trust store).
   - **Application Id** (default store): `jenkins`, only a label for the gateway.
   - **Global credentials**: enable, and list the Safes (and optionally Folders) to expose.
4. **Create a credential** of kind *Username with password* whose CyberArk ID is the Object name, then use it in a job. The plugin sends the job or run name with the password request, as its documentation says.

## Examples

**Test from the Jenkins controller**

```bash
curl --cacert gateway-ca.pem --cert jenkins.crt --key jenkins.key \
  "https://gateway.example.com:8443/AIMWebService/api/Accounts?AppID=jenkins&Safe=CI&Object=deploy-user"
```

## Notes

- Written from CloudBees' documentation, which names the settings and says the plugin calls the CCP REST web service (SOAP is no longer supported by CyberArk). It does not list the query parameters the plugin sends, and the entry has not been run against the gateway.
- The plugin also supports HTTP Basic authentication to the CCP and an unauthenticated mode for a CCP bound to localhost. The gateway identifies callers by network range, client certificate, a shared token or an identity token, not by HTTP Basic, so use a client certificate.
- The plugin can cache passwords and refresh them on a timer. Prefer the gateway's own cache (see caching.md) and a short plugin refresh, so rotation in the Safe reaches Jenkins quickly.
- The plugin's documentation names CloudBees CI 2.222.1.1 or later, Jenkins Credentials plugin 2.1.12 or later and a CCP version matching the vault. Whether it checks the CCP's version is not stated.

---
[All integrations](../README.md) | [Admin guide](https://github.com/Weaverlab-xyz/Credential-Gateway/blob/main/docs/admin-guide.md) | [Getting started](https://github.com/Weaverlab-xyz/Credential-Gateway/blob/main/docs/getting-started.md)
