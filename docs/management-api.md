# Management API

Everything the web console does is available as an API, so you can configure the gateway from scripts, pipelines and infrastructure-as-code. It is described by an OpenAPI document and has a built-in Swagger UI. Access uses **OAuth 2.0 access tokens**.

| | |
|---|---|
| Swagger UI | `https://<gateway>:9443/apidocs/` (also `/api/docs`) |
| OpenAPI document | `https://<gateway>:9443/api/openapi.json` |
| Served by | the admin listener (`admin.listen`), the same port as the console |

The OpenAPI document and the Swagger UI are public: they describe the API, they do not use it. Everything else needs a token.

## Turn on OAuth access

The gateway is an OAuth **resource server**. It verifies signed JWT access tokens from your authorization server (Entra ID, Okta, Keycloak, Auth0, any OpenID Connect provider) and lets a token do what its scopes allow. It never stores a client secret.

```yaml
admin:
  listen: 0.0.0.0:9443
  tls_cert: certs/server.crt
  tls_key: certs/server.key
  api:
    issuer: https://login.example.com/oauth2/default    # must equal the token's iss
    audience: ccgateway-api                              # the value tokens for this API carry in aud
    # optional:
    # scope_read: ccgateway.read       # these are the defaults
    # scope_write: ccgateway.write
    # scope_approve: ccgateway.approve
    # scope_roles: ccgateway.roles     # only for the Entitle adapter
    # jwks_url / jwks_file / ca_file   # if the issuer's keys are not at its discovery document
    # swagger_client_id: <a PUBLIC client id>   # for the Swagger UI's Authorize button
```

In your authorization server, register an API (resource) with that audience and the three scopes, give each automation client only the scopes it needs, and use the client credentials flow for machines. Tokens are checked on every request for signature, issuer, audience and expiry; keep them short-lived, because a token cannot be revoked at the gateway before it expires. Opaque (non-JWT) access tokens are not supported.

| Scope | Allows |
|---|---|
| `ccgateway.read` | every GET (state, audit, cache, approvals, catalog), and the preview and audit-verify calls, which change nothing |
| `ccgateway.write` | configuration changes, connector changes, test calls, clearing the cache and revoking a caller's secrets (also allows read) |
| `ccgateway.approve` | approving, denying and revoking human approvals. Separate on purpose: it does not come with write |
| `ccgateway.roles` | only the [Entitle adapter](entitle.md) (`/entitle/v1/`), and only when `admin.entitle.oauth` is on. It opens nothing else, and no other scope opens it |

The console follows the same split: a person signed in with SSO has the permissions of their [role](admin-guide.md) (reader: read; approver: read and approve; administrator: read and write, and approve unless a separate approver group is set), and the break-glass token has all three.

The console follows the same split: a person signed in with SSO has the permissions of their [role](admin-guide.md) (reader: read; approver: read and approve; administrator: read and write, and approve unless a separate approver group is set), and the break-glass token has all three.

A token with no matching scope gets `403` and a `WWW-Authenticate: Bearer error="insufficient_scope", scope="..."` header. An invalid, expired or wrong-audience token gets `401` with `error="invalid_token"`.

## Call it

```powershell
# 1. get a token (client credentials; values from your authorization server)
$tok = (Invoke-RestMethod -Method Post -Uri https://login.example.com/oauth2/default/v1/token `
  -Body @{ grant_type = "client_credentials"; client_id = $env:CLIENT_ID; client_secret = $env:CLIENT_SECRET; scope = "ccgateway.read ccgateway.write" }).access_token

# 2. use it
Invoke-RestMethod https://gateway.example.com:9443/api/state -Headers @{ Authorization = "Bearer $tok" }
```

```bash
curl -H "Authorization: Bearer $TOKEN" https://gateway.example.com:9443/api/state
curl -X PUT -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d @connector.json https://gateway.example.com:9443/api/connectors/github
```

In the Swagger UI choose **Authorize**, pick the flow (authorization code with PKCE for people, client credentials for a machine) and the scopes. For the authorization code flow, register `https://<gateway>:9443/apidocs/oauth2-redirect.html` as a redirect URI on a **public** client and set `swagger_client_id` to its id.

## What the API covers

| Area | Endpoints |
|---|---|
| Configuration | `GET /api/state`, `PUT /api/config` (Safes, callers and CCP accounts, saved together), `POST /api/preview` |
| Connectors | `PUT /api/connectors/{name}`, `DELETE /api/connectors/{name}`, `POST /api/preview/connector` |
| Callers | `POST /api/callers/{name}/revoke` |
| Approvals | `GET /api/approvals`, `POST /api/approvals/{id}/approve`, `.../deny`, `DELETE /api/approvals/grants/{id}` |
| Audit | `GET /api/audit`, `POST /api/audit/verify` |
| Cache | `GET /api/cache`, `POST /api/cache/clear` |
| Catalog | `GET /api/integrations` |
| Testing | `POST /api/test/provider`, `POST /api/test/ref` |

The document also describes the CCP endpoint (`/AIMWebService/api/Accounts`) so applications can see its parameters and errors. It is served by its own listener (`ccp.listen`), not on the management port.

The API manages what the console manages. Settings that live only in `config.yaml` (listeners, TLS files, `trusted_proxies`, `audit_headers` and so on) are not editable through it; change them in the file (or the Helm values) and reload.

## Behavior to know

- **The same rules as the console.** A literal secret in a Safe is refused with `400`; credentials are references (an environment variable name or a file). Saves are validated, kept comment-preserving, and applied without a restart; the previous file is kept as `.bak`.
- **Concurrent edits.** `GET /api/state` returns a `config_version`. Send it as `If-Match` on `PUT /api/config` and a save made from an out-of-date copy is refused with `409` instead of silently undoing someone else's change (a caller they just disabled, say). The console always does this. Without `If-Match` the save is applied as sent, so automation that can race with the console should send it.
- **Read-only mode** (always on in the Kubernetes chart) refuses every change with `403`, whatever the token's scopes; reads, previews and tests still work. A test sends the Safe's credential to the Safe's URL, so in read-only mode only a Safe already in the configuration can be tested, exactly as saved. Manage the configuration in your values or ConfigMap instead, and use `POST /api/preview` to produce the YAML.
- **Audit.** Changes made with a token are recorded with the identity `oauth:<subject> (client <azp>)`, so you can see which automation did what. Approvals made through the API carry the same identity.
- **Console sessions still work.** The signed-in console administrator's cookie is accepted too (changes need the `X-Requested-With: ccgw` header), which is how the console itself calls the API.
- **Where to run it.** The management port can change what credentials the gateway hands out. Keep it on a private network, behind your normal network controls, and use TLS.

## What has been tested

The token checks (signature, audience, issuer, expiry, scopes, the `scope` and `scp` claims, renamed scopes), the read-only rule, the spec being identical to the routes that exist (every route is documented with the right scope, nothing documented is missing, every `$ref` resolves), and the Swagger UI assets being served under a strict content policy, against a local OAuth issuer. **Not tested against a real identity provider**, and the Authorize dialog's flows were not exercised in a browser: check them with your provider and tell us what needs adjusting.
