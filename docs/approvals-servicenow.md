# Approvals in ServiceNow

Built-in [approvals](approvals.md) keep their state in one gateway's memory. With a ServiceNow approver the approval lives in ServiceNow instead: the gateway keeps nothing beyond a few seconds of answers, so several replicas agree, a restart forgets nothing, and no console is needed (it works in the Kubernetes chart). People approve where they already approve changes, with your existing groups, delegation and records.

> **Not verified against a live instance.** This was written from ServiceNow's table API and tested against a stand-in. Check the field names and values below on your instance before relying on it.

## How it works

For each caller, verified actor and target, the gateway uses a **correlation key** (a hash of the three, stored in the record's `correlation_id`).

1. A request that needs approval finds the newest record with that key, or opens one (`POST /api/now/table/<table>`) with `approval` set to `requested`. The caller gets `403 CCGW006` (proxy: `403` with `X-Approval-Request`) naming the record number, and `Retry-After: 30`.
2. Until a person decides, retries find the same record and wait.
3. When the record's approval field is `approved`, requests go through for `grant_ttl` counted from the record's last update (`sys_updated_on`). After that, the next request opens a new record: an old approval never carries on.
4. When it is `rejected`, requests are refused for `deny_cooloff` (default 15m), then a new record may be opened. A `cancelled` record is replaced at once.

The record's description tells the approver the caller, the verified identity, the credential, the reason the agent gave (marked as not verified) and how long approval lasts. The text is clipped and stripped of control characters, because the sender chose some of it.

**It fails closed.** If ServiceNow cannot be reached, answers with an error, or the credential is missing, the request is refused with `503` and the audit log says why (`approver unavailable: ...`). It never lets a request through because it could not ask.

The gateway asks ServiceNow at most once per key every 10 s (30 s while approved), so a polling agent does not hammer it. An approval revoked in ServiceNow therefore stops working within about 30 s.

## Configure

```yaml
approvers:
  - name: snow
    type: servicenow
    url: https://example.service-now.com     # the instance only
    table: change_request                    # where the records go (required)
    user: svc-credential-gateway
    password_env: SNOW_PASSWORD              # the NAME of an environment variable (or password_file)
    # or a bearer token instead: token_env: SNOW_TOKEN   (or token_file)
    fields:                                  # extra fields on every new record
      assignment_group: Secrets Approvers
      category: Access
    # approval_field: approval               # defaults
    # approved_value: approved
    # rejected_value: rejected
    # deny_cooloff: 15m
    # ca_file: /etc/ccgateway/snow-ca.pem

ccp_accounts:
  - safe: Prod
    object: db
    provider: wlc
    ref: {path: prod/db}
    callers: [billing]
    approval: {required: true, approver: snow, grant_ttl: 15m}
```

A connector uses the same `approval:` block. The gateway never stores a secret: `password_env`, `token_env` and the `*_file` options name where it is. The URL must be https (http only for localhost) and cannot carry credentials. `uses` (a number of requests per approval) is not available with an external approver.

## In ServiceNow

- The integration user needs to read and create records on the table.
- Choose a table whose approval field is driven by your approval rules (change requests, requested items). The gateway only reads the field named by `approval_field`; **your flows decide who approves and set it to `approved` or `rejected`**. A table that has no such rules would leave every record waiting.
- Records carry the key in `correlation_id`: you can list a workload's history by filtering on it.
- Audit: the gateway's audit log records `approval_required` with the record number, then `approved_by: servicenow:<number>` and `grant: <number>` on requests that went through. ServiceNow is the record of who approved.

## Limits

- The approver on the other side must be able to set the approval field; the gateway does not call back or push anything.
- Entitle and other systems are not supported yet; the request has to be one record per key that can be found again by a correlation value.
- Disabling or expiring a caller does not cancel its record in ServiceNow; an approval stands there until `grant_ttl` ends.
