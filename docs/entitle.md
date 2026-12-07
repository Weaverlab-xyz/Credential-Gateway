# Entitle: grant and revoke console roles

BeyondTrust Entitle (or any access manager that can call a REST adapter) can assign the console's [roles](admin-guide.md#roles) directly. Entitle's approval flow and end times then decide who may read, approve or administer the gateway, and a revoke takes effect at once: the person's live console sessions end.

There is a simpler route that needs no adapter: have Entitle manage membership of the IdP groups the gateway already maps to roles (see the admin guide). Use the adapter when you want a revoke to end sessions immediately, or when you do not want the IdP to hold these groups.

> **Not verified against a live Entitle tenant.** The adapter follows Entitle's published remote-adapter contract. The exact paths Entitle calls, the spelling of some JSON keys, how it matches its users to actors, and whether it calls revoke at expiry are unconfirmed. Treat the example below as a starting point and test with a non-production tenant first.

## What it serves

On the admin listener, under `/entitle/v1/`. One asset, `credential-gateway-console`, with three roles: `reader`, `approver`, `administrator`.

| Call | Does |
|---|---|
| `GET actors` | people with an assignment, and people who have signed in (identifier: lower-case email, else the IdP subject) |
| `GET assets` | the console asset and its roles |
| `GET permissions` | every current assignment (also under the singular key, because Entitle's documents use both spellings) |
| `POST give_access`, `POST revoke_access` | assign or remove a role; repeating either is harmless |
| `POST check_config` | succeeds only if the assignments file can be written |
| `POST create_actor`, `POST delete_actor` | add a person who has never signed in; delete removes their assignments and ends their sessions |

Responses use Entitle's `{"data": ...}` envelope with HTTP 200 on success.

## Configure

```yaml
admin:
  listen: 0.0.0.0:9443
  # ... TLS and OIDC as in the admin guide ...
  entitle:
    token_env: CCGW_ENTITLE_TOKEN            # the NAME of a variable (or token_file); never the token
    # assignments_file: console-roles.json   # default, beside config.yaml
    # roles: [reader, approver]              # what Entitle may grant; default all three
    # max_age: 24h                           # backstop: an assignment stops counting after this
```

Instead of a bearer token you can set `oauth: true` (with `admin.api`): Entitle then presents an OAuth access token carrying the scope `ccgateway.roles` (rename it with `admin.api.scope_roles`). That scope opens the adapter and nothing else, and no other scope opens the adapter.

Entitle's integration points at `https://<gateway>:9443/entitle/v1/` with the token as its bearer credential. A starting integration definition:

```json
{
  "name": "Credential Gateway console",
  "base_url": "https://gateway.example.com:9443/entitle/v1",
  "auth": { "type": "bearer", "token": "<from your secret store>" },
  "endpoints": {
    "get_actors": "GET actors",
    "get_assets": "GET assets",
    "get_all_permissions": "GET permissions",
    "give_access": "POST give_access",
    "revoke_access": "POST revoke_access",
    "check_config": "POST check_config"
  }
}
```

## How it behaves

- **Sign-in consults the assignments.** When someone signs in with SSO, the gateway looks them up by IdP subject or by **verified** email (an unverified email counts for nothing, unless `allow_unverified_email` is set). The role they hold from assignments is added to any they hold from groups. Someone with neither is still refused.
- **Revoke ends sessions.** `revoke_access` and `delete_actor` close that person's open console sessions. They can sign in again and get whatever they still hold.
- **Only the roles you allow.** With `roles: [reader, approver]`, Entitle cannot make anyone an administrator; a request for it is refused with 400.
- **Audited.** Every call is an `admin` audit event naming what was granted or revoked and how many sessions ended. Counter `ccgateway_entitle_requests_total{op,result}`.
- **Failed attempts lock out** the calling address, the same as console sign-in (with a count of their own, so bad adapter calls never lock out break-glass sign-in).
- **The store is bounded** at 10,000 people. When it is full, people who signed in but hold no role are forgotten, longest ago first; anyone holding a role is never dropped.
- **People are listed by email.** `get_actors` and `get_permissions` list only people with an email address, because that is what an access manager matches on. Someone assigned by a bare subject still gets their role at sign-in.

## Cautions

- **The adapter credential is powerful.** Whoever holds it can make anyone an administrator (unless `roles` leaves that out). Keep it in a secret store, rotate it, and keep it different from the console admin token: the gateway refuses the adapter's token if it equals the console's, and configuration validation rejects reusing the same variable or file.
- **Single instance.** Assignments live in one file. Replicas do not share it, and a read-only filesystem (the Kubernetes chart's console, for example) makes `check_config` and every write fail with a clear message. Run the adapter on one writable gateway, or use group-based roles for a fleet.
- **If Entitle never revokes,** an assignment stays until you remove it. Set `max_age` as a backstop and `session_ttl` to bound how long a session outlives a revoke that did not arrive.
- **Scope.** The adapter manages console roles only. It does not grant callers access to credentials; that stays with [approvals](approvals.md) and caller rules.
