# Where the Credential Gateway fits

BeyondTrust's **Secretless** is the product for workload identity: it proves what a workload is (by attesting the process, or from a
token the workload already carries) and brokers access to databases, cloud APIs and REST APIs without the workload holding a
credential. This gateway is not an alternative to it, and it should not grow into one.

The gateway is a small layer that sits in front of the Safes for two jobs:

1. **Compatibility.** Applications already written for a CCP (Central Credential Provider) API keep working, with no code change.
2. **Caching and protection for the Safes.** Values read from a Safe are cached in memory, revalidated cheaply, and the Safe's rate
   limit is shared out across a fleet.

Plus one convenience that follows from those: **drop-in integrations**, ready-made connector and CCP-client setups that you load
from the catalog instead of writing.

## Which one do I use?

| Your situation | Use |
|---|---|
| The workload must prove *what it is* (binary, script, process ancestry, a cloud or CI identity) before getting anything | Secretless |
| A database, SSH or cloud-provider credential must be injected at the protocol level | Secretless |
| You need a policy engine, federation across clouds or trust domains, or SPIFFE identities | Secretless |
| An application already calls a CCP API (`/AIMWebService/api/Accounts`) and you want it to read from a BeyondTrust Safe | This gateway |
| Many clients read the same Safe secrets and you want to stay inside the Safe's rate limits | This gateway |
| You want a tested, ready-made setup for a known CCP client or a REST API that takes an API key or bearer token | This gateway (integration catalog) |

If your problem is in both lists, the two can be used together: Secretless for workload identity, this gateway for the CCP-shaped and
cached reads from the Safes.

## What the gateway is for, and what it is not for

| In scope | Not in scope (use Secretless) |
|---|---|
| CCP-compatible API, with filters and the `content_field` mapping | Attesting the calling process |
| In-memory caching with change-marker revalidation, refresh-ahead, lease handling | Database and SSH protocol proxying |
| Safe rate budget across a fleet, `Retry-After` handling | Minting cloud (AWS, Azure, GCP) credentials |
| The integration catalog (drop-in connectors and CCP clients) | SPIFFE and cross-domain federation |
| Identifying the *client* well enough to apply a per-client allowlist | A general policy engine |
| An HTTP forward proxy for clients that cannot do better (see below) | Token exchange and delegation as a service |

## The HTTP proxy and the identity features

The forward proxy that adds a credential to an HTTP request, and the caller identity checks (network range, certificate, token,
Kubernetes or cloud identity token), exist because a CCP-style gateway has to know who is asking and some clients can only be pointed at
a proxy. They are the **compatibility path**, not the product direction:

- They identify a caller from its network address, certificate or a token. They do not attest the process, so they are weaker than
  Secretless identity for the same workload.
- New capability in this area goes to Secretless. This repository takes fixes, not new identity or injection features.

## Reading this alongside the rest of the documentation

Several documents describe agent and delegation features ([agents.md](agents.md), [approvals.md](approvals.md), the delegation tokens
in [caller-identity.md](caller-identity.md)). Treat them as controls for the gateway's own callers, not as a separate agent-identity
platform.
