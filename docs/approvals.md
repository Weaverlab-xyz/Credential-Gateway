# Human approval for sensitive credentials

Some credentials should not go to an agent just because it asked: a production database login, a payments key. A connector or CCP account can require **a person to approve first**. The agent's first request is refused and shown to an approver; once approved, the agent's next requests go through for a limited time.

```yaml
# a connector
name: prod-payments
match: {host: payments.example.com}
provider: wlc
ref: {path: prod/payments/key}
inject: {type: bearer}
callers: [agents]
approval:
  required: true
  grant_ttl: 15m     # the longest an approval lasts (default 15m, at most 24h)
  uses: 0            # 0 = any number of requests within the time; 3 = three requests
```

The same `approval` block works on a CCP account. In the console it is the **Approval** section of the connector and account forms.

## What the agent sees

- **CCP:** `403` with `ErrorCode: CCGW006` and a message with a request id, plus `Retry-After: 30`.
- **Proxy:** `403` with the text `a person must approve this request first (request <id>)`, plus `X-Approval-Request: <id>` and `Retry-After: 30`.

The agent (or its framework) should retry after the delay. Polling does not pile up requests: while one is waiting, the same request id is returned.

## What the approver does

Open the **Approvals** tab. It shows each waiting request: the caller, the verified actor (for example a token's subject), what it wants, and the reason the agent gave (the CCP `Reason` parameter; this is what the client *says*, unchecked). **Approve** grants it for up to the connector's `grant_ttl`; **Deny** drops it. Under **Approved** you can **Revoke** a grant at once.

An approval is specific to the caller, the verified actor (so approving one agent run does not approve the next) and the target. A request nobody answers is dropped after an hour.

## Audit

Every step is in the audit log: `approval_required` when a request is refused (with the request id), `approved`, `denied` and `revoked` with the approver's console identity, and `approved_by` and `grant` on the requests that went through. The metric `ccgateway_approvals{state="pending|granted"}` shows the queue.

## Approvals that Password Safe enforces

If a managed account's Password Safe access policy requires approval to release, Password Safe sends the request to its own approvers; the gateway adds no approval of its own. The gateway shows what is happening:

- **CCP:** `403` with `CCGW006` and `Retry-After: 30`, the same code as a gateway approval, saying the Safe requires a person to approve.
- **Audit log:** outcome `approval_required`, and the detail carries Password Safe's own explanation (clipped to 200 characters).
- The gateway **does not check the request in** while it waits, because that would withdraw it from the approvers. Look for the pending request in Password Safe under the gateway's API identity, with the reason the gateway set.

The gateway recognises this by Password Safe's answer (a 400, 403, 409 or 423 whose message mentions approval or pending). That wording has not been checked against a live tenant: if an approval-gated account still shows as a generic `safe error` in the audit log, read the detail and report the message so the match can be extended.

## Approvals held in another system (ServiceNow)

For a fleet, a restart-proof approval, or a read-only console (the Kubernetes chart), let an external system hold the approval. Name an approver on the connector or account:

```yaml
approval:
  required: true
  approver: snow      # an entry of the top-level approvers list
  grant_ttl: 15m      # how long an approval lasts, counted from when the ticket was approved
```

The gateway opens one ServiceNow record per caller, verified actor and target, follows its approval field, and keeps nothing itself, so any replica gives the same answer and a restart forgets nothing. Setup, field mapping and behaviour: [approvals-servicenow.md](approvals-servicenow.md).

## Limits you need to know

- **Built-in approvals are single-instance.** Pending requests and grants live in one gateway's memory. A restart forgets every approval (it fails closed: the agent asks again). In a fleet, the agent and the approver would have to reach the same instance. For a fleet use an [external approver](approvals-servicenow.md).
- **Built-in approvals need a writable console.** An approver acts in the console, so the gateway refuses to start with `approval.required` (and no `approver`) if the console is off or read-only. That includes the Helm chart, whose console is always read-only; use an external approver there.
- **Disabling or expiring a caller** drops the built-in approvals it held. An external approval stands in the ticket system until it runs out.
- Approval controls who gets a *new* credential. It does not recall one already handed out.
