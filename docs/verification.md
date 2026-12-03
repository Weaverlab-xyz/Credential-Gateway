# What has been verified, and how to verify the rest

The gateway is tested thoroughly against mock Safes and local test identity providers, but a mock only proves what its author thought of. This page lists what has been checked against the real thing, and gives a short procedure for each item that has not, so anyone with a tenant can check it and record the result.

Never paste a secret, token or tenant identifier into an issue or a pull request. Describe the result (worked, failed, and the error code) instead.

## Status

| Area | Checked against the real service? | Notes |
|---|---|---|
| Workload Credentials: static secret read through the proxy | **Yes** (2026-12-02, by the project owner) | |
| Workload Credentials: dynamic secrets and leases | No | Procedure 2 |
| Password Safe: managed account read, check-in | No | Procedure 3 |
| Secrets Safe: credential, text and file secrets | No | Procedure 4 |
| CCP API with a real client | No | Procedure 5 |
| Cache behavior against real change markers | No | Procedure 6 |
| Outage behavior (`stale_if_error`) | No | Procedure 7 |
| Identity tokens from a real cluster or cloud | No | Procedure 8 |
| Console sign-in through a real identity provider | No | Procedure 9 |
| Audit forwarding to a real syslog or SIEM | No | Procedure 10 |
| Catalog entries marked *from-docs* | No | Each entry says so; run its setup and report |

## Before you start

- `ccgateway check -config config.yaml` (if your version has it) confirms the file is valid and that each Safe accepts the gateway's credentials, without reading a secret. Otherwise use **Test connection** on each Safe in the console.
- Run the gateway on a host or container that is not shared, with the audit log on: every procedure below ends by reading the audit entry.
- Use a test secret that is safe to read and, for Password Safe, an account where a check-out and check-in is harmless.

## Procedures

### 1. Static secret (done)

Connect a Workload Credentials Safe, add a connector or CCP account for one static secret, read it, and confirm the field names and the audit entry.

### 2. Dynamic secrets and leases

1. Add a connector for a dynamic secret and read it twice within its lease.
2. Expect: one lease created (the second read is a cache hit), visible on the Cache tab with "lease ends in".
3. Click **Clear** on that Safe. Expect: the lease is revoked in the Safe (check the Safe's own view).
4. Disable the caller that read it (`disabled: true`). Expect: a cached lease is revoked.

### 3. Password Safe

1. Connect a Password Safe (API key policy, or OAuth if you use it) and add a CCP account for one managed account.
2. Read it through the CCP endpoint. Expect: `Content` is the password, and the request is **checked in** straight away (look at the request in Password Safe: it must not stay open).
3. Make the read fail after the password is fetched (for example block the check-in call) and confirm the request fails rather than returning the password, as the README says.
4. Leave caching off for this Safe unless you know check-in does not rotate the password.

### 4. Secrets Safe

Read one credential secret, one text secret and one file secret. Expect: `password` for a credential, and `text` / `content` for the others, with `content_field` available to pick another field.

### 5. CCP API with a real client

Point a real CCP client (the CCP client catalog entries list some) at the gateway with an `AppID` and a caller that matches it. Expect: the same response shape the client already expects (`Content`, `UserName`, `Address`, `Name`, `Safe`, `Folder`, `PasswordChangeInProcess`). Report any field the client reads that is missing. Also try `Query`, `QueryFormat=Regexp` and a request without `Object` if your client sends them.

### 6. Caching against real change markers

1. Enable caching with a short TTL and `conditional: true` on a Safe that supports change markers.
2. Read the secret, change it in the Safe, wait past the TTL, read again.
3. Expect: the new value (the marker changed, so the gateway re-read it), and a "refetched" count on the Cache tab. Without a change, expect "confirmed unchanged" and no re-read.

### 7. Outage behavior

1. Enable `stale_if_error` on a connector or account with a short TTL.
2. Read it once, then make the Safe unreachable (block the route to it) and wait past the TTL.
3. Expect: the next read still succeeds, the audit entry says it was served past its TTL, and `served_stale` increases. After the window passes, expect an error.
4. Restore the route and confirm a fresh value is used.

### 8. Identity tokens from a real cluster or cloud

Follow [kubernetes.md](kubernetes.md) and [caller-identity.md](caller-identity.md): configure a `jwt` caller with your cluster or cloud issuer, present a projected service-account token as the Bearer token, and read a credential. Expect: the audit entry shows the verified subject and issuer. Then present a token with the wrong audience and confirm a `403`.

### 9. Console sign-in through an identity provider

Configure `admin.oidc` with your provider, sign in, and confirm the role (read or write) matches your group. Then confirm a token with the wrong audience or scope is refused by the management API.

### 10. Audit forwarding

Point a syslog or webhook sink at a real collector, make a few requests, then stop the collector and confirm the gateway keeps serving and counts the dropped records, and that nothing is lost on a clean shutdown.

## Recording a result

Open a pull request that changes the **Status** table above (yes, with the date and what you ran, never with secrets). For a catalog entry, also remove its *from-docs* status and note what you changed. If something failed, open an issue with the error code and the audit `detail` text.
