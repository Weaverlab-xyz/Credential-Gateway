# Signing in to the reverse proxy with OIDC

An MCP client can reach a bearer-token MCP server (such as the Pathfinder MCP gateway) through the [reverse proxy](reverse-proxy.md) without holding the server's token. This page covers the client side: the person or agent signs in with your identity provider (OIDC), and the gateway checks the access token, then adds the MCP token it reads from a Safe.

```
MCP client ──(1) no token──▶ gateway ──▶ 401, "sign in at <metadata URL>"
MCP client ──(2) reads the metadata, signs in at your identity provider, gets an access token
MCP client ──(3) Authorization: Bearer <OIDC access token> ──▶ gateway ──▶ MCP server
                                                       (token checked, then replaced by the Safe's token)
```

The gateway issues no tokens and does not take part in the sign-in. It only says where to sign in (step 1) and verifies the result (step 3), with the same `jwt` check callers already use ([caller-identity.md](caller-identity.md)). If your clients already get tokens some other way (a workload identity, a CI token, a token pasted into the client), you do not need this page: step 3 works without discovery.

## Set it up

1. **A caller that accepts the token.** Add a caller with a `jwt` block for your identity provider. `audience` must be what the provider puts in the token's `aud`, and at least one of `subject`, `subject_prefix` or `claims` is required.
2. **The listener says where clients sign in.** Add `oauth` to the `reverse` section. The address clients use to reach the reverse listener is set here (see "Telling clients the address" below) and is never taken from the request alone. Every `authorization_servers` entry must equal the `jwt.issuer` of a caller, or the gateway refuses to start:

   ```yaml
   reverse:
     listen: ":8443"
     tls_cert: ./certs/server.crt
     tls_key: ./certs/server.key
     oauth:
       public_url: https://gateway.example.com:8443
       authorization_servers: ["https://login.example.com/tenant/v2.0"]
       scopes: ["mcp.access"]          # optional, advertised as scopes_supported
   ```
3. **Opt a connector in.** Add `oauth: true` to its `reverse` block:

   ```yaml
   reverse: {enabled: true, path: /pathfinder, upstream_path: /mcp, oauth: true}
   ```
   In the console, tick "Let MCP clients sign in with OIDC" on the connector. On Kubernetes set `gateway.listeners.reverse.oauth` in the chart ([kubernetes.md](kubernetes.md)).
4. **Point the client at the URL** (`https://gateway.example.com:8443/pathfinder`) with no token configured. A client that follows the MCP authorization flow finds the sign-in details itself.

## Telling clients the address

Set exactly one of these in `reverse.oauth`:

| Setting | Use it when |
|---|---|
| `public_url: https://gateway.example.com:8443` | you know the address when you write the configuration (https, host and port only) |
| `public_url_env: GATEWAY_PUBLIC_URL` | the address is only known after the first deploy (an app that gets its address when it is created). Set the environment variable to the full URL and re-apply; the variable must be set when the gateway loads its configuration, or it refuses to start |
| `public_hosts: [gateway.example.com, gateway.example.com:8443]` | clients may use more than one name. The gateway advertises `https://` plus the request's `Host` header, but only when it is in the list; any other host gets the plain `403`, so a forged `Host` header cannot steer clients anywhere else |

`X-Forwarded-Host` is never used. Behind a load balancer, list the host name clients type, and make sure the balancer passes it through as the `Host` header.

## What the gateway answers

| Request | Answer |
|---|---|
| No token, or a token that does not verify, on an opted-in connector | `401` with `WWW-Authenticate: Bearer resource_metadata="<public_url>/.well-known/oauth-protected-resource/<path>"` (and `error="invalid_token"` if a token was sent) |
| `GET /.well-known/oauth-protected-resource/<path>` for an opted-in connector | the protected-resource metadata ([RFC 9728](https://www.rfc-editor.org/rfc/rfc9728)): `resource`, `authorization_servers`, `bearer_methods_supported`, `scopes_supported` |
| A token that verifies but does not satisfy any caller's rules (wrong group or scope, say) | the same `401` with `error="invalid_token"`: nobody was identified, so the client is told to sign in again |
| A token that satisfies a caller which also needs a SPIFFE ID the client did not prove | `403`: the person is signed in, the device is what is missing |
| A token that identifies a caller who may not use this connector | `403`: signing in again would not help |
| Anything else: a connector that did not opt in, an unknown path, another `/.well-known/` path, a refused `Origin` | the same `403` as always |

What this reveals: a stranger who asks for an opted-in path learns that the path exists and which issuer signs people in. That is the point of discovery, and it is why it is per connector and off by default. Connectors you leave alone keep the uniform `403`.

## Microsoft Entra ID

Not tried against a real tenant; the shape below follows Microsoft's documentation, so check each value in your own tenant.

1. Register an application for the gateway (the "resource") in Entra ID, set an Application ID URI (for example `api://<app-id>`) and expose a scope such as `mcp.access`. Turn on *Assignment required* for its enterprise application and assign the people or groups who may use it. That is what limits who can get a token.
2. Register the client application (or use the client's own registration) with the redirect URI its MCP client documents, and grant it the scope.
3. Configure the gateway. Entra v2 tokens have `iss` of `https://login.microsoftonline.com/<tenant-id>/v2.0` and `aud` of the resource application's client ID. `sub` is opaque and different for each application, so match on claims:

   ```yaml
   callers:
     - name: mcp-users
       jwt:
         issuer: https://login.microsoftonline.com/<tenant-id>/v2.0
         audience: <resource application client id>
         claims: {tid: <tenant-id>, scp: mcp.access}
   reverse:
     oauth:
       public_url: https://gateway.example.com:8443
       authorization_servers: ["https://login.microsoftonline.com/<tenant-id>/v2.0"]
       scopes: ["api://<app-id>/mcp.access"]
   ```
   `claims` takes one value or a list (any of). A claim that holds an array, such as `groups`, matches when it contains a wanted value, and `scp` matches one scope in a space-separated list. To limit access to members of particular groups, list their object IDs: `claims: {tid: <tenant-id>, scp: mcp.access, groups: [<group object id>, <group object id>]}`. Add the `groups` claim to the application's token configuration first. If a user belongs to more than about 200 groups, Entra leaves `groups` out of the token (a "group overage"), so the match fails and that user is refused; use app roles or *Assignment required* for large directories. Not tried against a real tenant.

Things that may stop a client from working with Entra, to check first:
- **No dynamic client registration.** Entra does not let a client register itself on the fly. A client that insists on it will fail; a client that accepts a pre-registered client ID will work.
- **Audience.** Entra puts the application's ID in `aud`, not the gateway's URL, and does not honor the `resource` parameter (RFC 8707) that the MCP specification asks clients to send. A client that requires the two to match will reject the flow.
- **`AADSTS9010010`.** Entra refuses a `resource` that does not agree with the requested scope, and MCP clients send the gateway's URL. Claude Code users report this error with Entra-protected servers. Making the gateway's public URL the application's ID URI may help; not tried here.
- **Discovery document.** Entra publishes OpenID Connect discovery (`/.well-known/openid-configuration`). A client that looks only for OAuth 2.0 authorization-server metadata (RFC 8414) may not find it.

## Okta

Not tried against a real org either. Use a custom authorization server (the org authorization server does not issue access tokens for your own APIs).

1. In Okta, use or create an authorization server (the `default` one is at `https://<org>.okta.com/oauth2/default`). Set its audience to a value of your choice (for example `api://gateway-mcp`), add a scope such as `mcp.access`, and an access policy that allows only the people and clients that should reach the gateway.
2. Register the MCP client as an OIDC application (or enable dynamic client registration, if your org allows it and the client uses it).
3. Configure the gateway:

   ```yaml
   callers:
     - name: mcp-users
       jwt:
         issuer: https://<org>.okta.com/oauth2/default
         audience: api://gateway-mcp
         claims: {cid: <the client application's client id>}
   reverse:
     oauth:
       public_url: https://gateway.example.com:8443
       authorization_servers: ["https://<org>.okta.com/oauth2/default"]
       scopes: ["mcp.access"]
   ```
   To limit access by group, add a `groups` claim to the authorization server's access tokens (a claim of type Groups with a filter) and list the group names: `claims: {groups: [mcp-users, mcp-admins], cid: <client id>}`. Okta access tokens carry the client's ID in `cid` and the user in `sub` (use `subject_prefix` to match a domain's users if `sub` is the login name in your configuration). Who may get a token is decided by the authorization server's access policy.

Things to check first: whether the client you use registers itself dynamically (Okta supports it, but an admin must allow it), and whether it sends the `resource` parameter, which Okta custom authorization servers may ignore (the audience is fixed on the server).

Challenges and metadata requests are counted: `ccgateway_oauth_challenges_total{connector,reason}` (`no_token`, `invalid_token`) and `ccgateway_oauth_metadata_total{connector}`, so you can see how many clients arrive without a token compared with how many sign in.

## Other providers

Any provider that issues signed JWT access tokens and publishes OIDC discovery works for step 3. A provider that also supports dynamic client registration and resource indicators (Keycloak, for one) is the closest fit for MCP clients that follow the specification strictly.

## Not verified

This was built from the MCP authorization specification and RFC 9728 and tested with a local OIDC issuer and simulated services. It has not been tried with a real MCP client completing the sign-in, with Entra ID or Okta, or with the real Pathfinder MCP gateway. Tell us what a given client does so this page can be corrected.
