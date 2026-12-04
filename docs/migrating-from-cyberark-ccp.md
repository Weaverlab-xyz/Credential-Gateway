# Migrating from CyberArk CCP

The gateway answers the same request the CyberArk Central Credential Provider does, so most applications move by changing one
URL. This guide covers the parts that are not a URL change: who is allowed to ask, where each secret now lives, and how to cut over
without an outage.

It was written from the gateway's behaviour and CyberArk's public documentation. It has not been run against a live CyberArk CCP
or against every client; see [verification.md](verification.md) for what has been checked. Pilot one application first, as step 5 describes.

## What stays the same, and what changes

| | CyberArk CCP | Credential Gateway |
|---|---|---|
| Request | `GET /AIMWebService/api/Accounts?AppID=&Safe=&Object=` | The same path and parameters |
| Reply | JSON with `Content`, `UserName`, `Address`, `Name`, `Safe`, `Folder`, `PasswordChangeInProcess` | The same fields; `Database` and `PolicyID` are added when the account declares them |
| Query filters | `Safe`, `Folder`, `Object`, `UserName`, `Address`, `Database`, `PolicyID`, `Query` | The same. Any other field in `Query` is refused with `400`, never ignored |
| Who may ask | The application's **provisioning**: an AppID plus allowed machines and certificate attributes, kept in the vault | A **caller** in the gateway's configuration: network range, client certificate, token or identity token. An AppID alone is only a label |
| Where the secret is | A CyberArk Safe | A BeyondTrust Safe (Password Safe, Secrets Safe or Workload Credentials), named in the account's `provider` and `ref` |
| Unknown or unauthorized | `403` or `404` | `403`, identical for an unknown account and an unauthorized caller, so a caller cannot probe for names |

Accepted and ignored: `ConnectionTimeout` and `FailRequestOnPasswordChange`. Not returned: `DeviceType` and `CreationMethod`.
If a client reads either of those, test it before cutting over.

## The plan

1. **Inventory** what is using CCP today.
2. **Decide where each secret lives** in BeyondTrust.
3. **Generate** callers and accounts with `ccgateway migrate`.
4. **Merge and check** the result.
5. **Pilot** one application.
6. **Cut over** the rest, then retire the CyberArk side.

### 1. Inventory

You need one row per application and account pair. The sources, best first:

- Your CyberArk Application Identity Management (AIM) provisioning: each application's AppID, its allowed machines (IP addresses or ranges), and any
  certificate attributes. Export or copy these from the PVWA console or your provisioning scripts.
- The accounts each application is authorised on, from the Safe memberships of the application's identity.
- A search of source control and configuration management for `AIMWebService` or `AppID=`, to find callers nobody listed.

Put them in a CSV. `ccgateway migrate -template` prints one with every column:

```powershell
ccgateway migrate -template > inventory.csv
```

| Column | Meaning |
|---|---|
| `app_id`, `safe`, `object` | Required. The three values the application sends today |
| `allowed_machines` | The application's allowed machines. IP addresses or ranges, separated by `;`. A host name cannot be used: the gateway matches addresses |
| `client_cert_cn`, `client_cert_dns` | Client certificate attributes, if the application uses a certificate (needs mutual TLS on the CCP endpoint) |
| `username`, `address`, `database`, `policy_id` | Attributes clients filter by or read back. Only fill the ones the application uses |
| `provider`, `ref` | Which BeyondTrust Safe serves the secret, and how to find it there (step 2) |
| `content_field` | For a Workload Credentials secret whose field is not called `password`, `text` or `content` |
| `notes` | Yours. Ignored |

Columns can be in any order, and extra columns are ignored.

### 2. Decide where each secret lives

CyberArk Safes and BeyondTrust Safes are different things, and the gateway does not copy secrets between them: it only looks them up
when an application asks. Moving the secrets themselves (onboarding the accounts into Password Safe, Secrets Safe or Workload
Credentials) is done with BeyondTrust's own tools and is outside this guide.

For each account, fill `provider` (the name of a Safe in `config.yaml`) and `ref`:

| Kind of Safe | `ref` keys | Example |
|---|---|---|
| Password Safe | `system`, `account` | `system=db01;account=svc-billing` |
| Secrets Safe | `title`, `path` | `title=billing-db;path=Prod` |
| Workload Credentials | `name`, `folder`, `path`, `kind` | `name=billing-db;folder=prod` |

Leave them empty for an account you have not placed yet. The tool lists it and leaves it out; it never invents a mapping.

### 3. Generate

```powershell
ccgateway migrate -in inventory.csv -out migration -config config.yaml
```

With `-config`, the tool checks each `provider` against the Safes you have configured, validates the `ref` keys for that kind of Safe,
and avoids caller names already in use. Without it, it accepts any provider name.

It writes two files into `migration/` and contacts nothing:

- `migration-callers-accounts.yaml`: the `callers` and `ccp_accounts` sections.
- `migration-report.md`: what it did, and what needs a decision.

It will not overwrite files from an earlier run (use a new `-out` folder, or `-force`), and it refuses an inventory over 8 MB rather than reading half of it.

The exit code is `0` when nothing is left to decide, `2` when files were written but items need a decision, and `1` on an error.

What it decides for you, and why:

- **An application with no network range and no client certificate is written `disabled: true`.** CyberArk's allowed machines were doing that
  job; an AppID is only a label anyone can type. Add a network range, a client certificate or a token, then remove the line.
- **Host names in allowed machines are left out** and reported, because the gateway matches addresses.
- **A very wide range** (`/8` or shorter, so almost everything) is kept but reported: it does not identify the application.
- **Several certificate names for one application**: a caller takes one, so the first is used and the rest are reported.
- **The same account listed by several applications** becomes one account with all of those callers.
- **Accounts already defined in your configuration** are left alone.

A result looks like this:

```yaml
callers:
  - name: billing
    app_id: billing
    cidrs:
      - 10.1.2.0/24
    cert_dns:
      - billing.corp.example
ccp_accounts:
  - safe: Prod
    object: db-reader
    provider: ps-prod
    ref:
      system: db01
      account: svc-billing
    callers:
      - billing
    database: orders
```

Run it again as you fill in the inventory, until the report has nothing under "Needs a decision".

### 4. Merge and check

Copy the two sections into `config.yaml` (or your Helm values), then:

```powershell
ccgateway check -config config.yaml
```

`check` says whether the configuration would start and whether each Safe is reachable, without reading any secret. In the console, the
*Callers & CCP* page shows the same callers and accounts.

### 5. Pilot one application

Choose a low-risk application, and keep CyberArk running for it.

1. Point the application at the gateway: the base URL changes from `https://cyberark.example.com/AIMWebService` to
   `https://gateway.example.com:8443/AIMWebService`. Nothing else in the request changes.
2. Make sure the application's TLS trust includes the gateway's certificate authority, and its client certificate, if it uses one, is accepted.
3. Compare the replies: the same account should return the same `UserName`, `Address` and `Content` from both. The fields the application
   reads are the ones that matter; see the table above for what differs.
4. Watch the audit log (`ccgateway -verify-audit` checks its chain) for the application's requests, and look for `403` and `400` responses. A `403` means
   the caller did not match every identifier set on it (network, certificate, token), or the account does not list it.

Roll back by pointing the application at CyberArk again; neither side knows about the other.

### 6. Cut over, then retire

Move the remaining applications in groups, one at a time per team. When an application has run on the gateway for as long as your
change process needs, remove its CyberArk provisioning. When the last one is done, the CyberArk side can be retired on your own schedule.

## If something does not match

| Symptom | Likely cause |
|---|---|
| `403` for a request that works against CyberArk | The caller's network range does not cover the source address (check for a load balancer or NAT in front), the certificate did not match, or the account does not list the caller. The reply is the same on purpose |
| `400` with `CCGW003` | The `Query` has a field the gateway does not support. Use `Safe`, `Folder`, `Object`, `UserName`, `Address`, `Database` or `PolicyID` |
| `403` for an account that exists in the Safe | `Safe` and `Object` must be defined as a `ccp_accounts` entry; the gateway does not search a Safe, and an undefined account looks the same as an unauthorized caller |
| A client reads `DeviceType` or `CreationMethod` | These are not returned. Raise it before cutting that client over |
| Content is empty | A Workload Credentials secret with unusual field names needs `content_field` |

## What this does not do

It does not move secrets, rotate them, or manage their lifecycle: those stay in BeyondTrust. It does not read CyberArk. It cannot
tell you which applications you have; only your inventory can, so spend the time on step 1.
