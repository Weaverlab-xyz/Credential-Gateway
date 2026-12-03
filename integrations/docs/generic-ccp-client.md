<!-- Generated from entries/generic-ccp-client.yaml by `go run ./tools/gen-integration-docs`. Do not edit by hand. -->

# Any application using a CCP-style API

> Call the gateway's CCP-compatible endpoint from your own scripts and applications.

| | |
|---|---|
| Vendor | Generic |
| Category | Automation |
| How it works | CCP-compatible API |
| Vendor documentation | <https://github.com/Weaverlab-xyz/Credential-Gateway/blob/main/docs/admin-guide.md> |
| Status | Tested against the gateway. |

## What it does

Applications built for a CCP-style credential API only need a new base URL. The request is
`GET /AIMWebService/api/Accounts` with an `AppID` and either `Safe` + `Object` or a `Query` string.
The response is JSON with `Content` (the password), `UserName`, `Address`, `Name`, `Safe` and `Folder`.

## What the secret must contain

Whatever the CCP account maps to. Text and file secrets from Secrets Safe are returned in Content.

Fields used: `password`.

## Set it up

1. In the gateway console open *Callers & CCP*.
2. Add a **caller** for the application: its network range (and an AppID, which is only a label, so never use it alone).
3. Add a **CCP account**: choose the Safe name and Object name the application will ask for, map them to a Safe and secret, and tick the caller.
4. Call the endpoint (below). A request that does not match gets `403` with the same body whether the account does not exist or the caller is not allowed.
5. Supported lookups: `Safe`, `Folder` (accepted, defaults to `Root`) and `Object`, as separate parameters or as `Query=Safe=X;Folder=Y;Object=Z`. Without `Object` the gateway can find the one account matching `UserName`, `Address`, `Database` or `PolicyID`; `QueryFormat=Regexp` is supported. Other query fields and formats get `400` (error code `CCGW003`).

## Examples

**curl**

```bash
curl --cacert gateway-ca.pem \
  "https://gateway.example.com:8443/AIMWebService/api/Accounts?AppID=billing&Safe=Prod&Object=db-reader"
```

**PowerShell**

```powershell
$r = Invoke-RestMethod "https://gateway.example.com:8443/AIMWebService/api/Accounts?AppID=billing&Safe=Prod&Object=db-reader"
$password = $r.Content
```

**Python**

```python
import requests
r = requests.get(
    "https://gateway.example.com:8443/AIMWebService/api/Accounts",
    params={"AppID": "billing", "Safe": "Prod", "Object": "db-reader"},
    verify="gateway-ca.pem", timeout=10,
)
r.raise_for_status()
password = r.json()["Content"]
```

**Query form**

```bash
curl --cacert gateway-ca.pem -G "https://gateway.example.com:8443/AIMWebService/api/Accounts" \
  --data-urlencode "AppID=billing" --data-urlencode "Query=Safe=Prod;Folder=Root;Object=db-reader"
```

## Notes

- Never log the response. Responses carry `Cache-Control: no-store`; do not cache them yourself longer than you must.
- Error bodies are `{"ErrorCode": "CCGW00x", "ErrorMsg": "..."}` with the gateway's own codes: CCGW001 denied or not found, CCGW002 the Safe could not provide the credential, CCGW003 malformed or unsupported query, CCGW004 not a GET.

---
[All integrations](../README.md) | [Admin guide](https://github.com/Weaverlab-xyz/Credential-Gateway/blob/main/docs/admin-guide.md) | [Getting started](https://github.com/Weaverlab-xyz/Credential-Gateway/blob/main/docs/getting-started.md)
