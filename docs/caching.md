# Caching

The gateway can keep a secret it has read from a Safe in memory and serve applications from that copy. This keeps request
latency low and, more importantly, keeps the gateway well under the Safes' rate limits: a busy connector costs the Safe one read
per TTL instead of one per request.

Cached values live **only in memory**. They are never written to disk, they are zeroed when they expire, are cleared or are replaced,
and the console's cache listing never contains a value.

## Setting a policy

Caching is **off unless you turn it on**, which is the safe default (a rotating password should not be cached by surprise).
You set a **default on each Safe** and can **override it per connector or CCP account**. Anything you leave empty is inherited.

In the console: the Safe form has *Cache TTL* and *Refresh ahead*; connector and CCP account forms have a *Caching (optional)* section
that shows what it inherits. In `config.yaml`:

```yaml
providers:
  - name: wlc-prod
    type: workloadcreds
    # ...
    cache_ttl: 5m               # default for everything that reads this Safe
    cache_refresh_ahead: 30s    # optional: refresh in the background when 30s of life remain
    # cache_conditional: false  # optional: turn off marker checks (default true)

ccp_accounts:
  - safe: Prod
    object: db-reader
    provider: wlc-prod
    callers: [billing-app]
    cache: {ttl: 1m}            # override for this account
```

A connector file takes the same `cache:` block:

```yaml
name: github
match: {host: api.github.com}
provider: wlc-prod
ref: {path: prod/github/token}
inject: {type: bearer}
callers: [ci-runners]
cache:
  ttl: off                      # this connector always reads the Safe
```

| Setting | Meaning |
|---|---|
| `ttl` | How long a value is acceptable to this consumer, like `30s`, `5m`, `1h`. `off` (or `0`) means no caching. Maximum `24h`: a longer cache would outlive normal credential rotation, so it is refused when the config loads. |
| `refresh_ahead` | When this much of the TTL is left, a hit also refreshes the value in the background, so requests rarely wait. Must be shorter than `ttl` (an inherited window longer than a short TTL is shortened to half of it). |
| `conditional` | After the TTL, ask the Safe whether the secret **changed** (a cheap request) instead of reading it again. Default `true`. |

Bad values are rejected when the config is loaded or saved, never discovered at runtime.

## How a request is served

1. **Fresh**: the value is younger than this consumer's TTL. It is served from memory. If it is inside the refresh-ahead window, a background refresh starts; the caller is **not** made to wait.
2. **Expired, conditional on**: the gateway asks the Safe for the secret's *change marker*. If it is unchanged, no secret is read and nothing is checked out; the value is simply good for another TTL. If it changed (or the check fails), the secret is read again.
3. **Expired, or never cached**: the secret is read from the Safe.

| Safe | Change marker used | The check never... |
|---|---|---|
| Password Safe | the managed account's `LastChangeDate` (advances when the password is rotated) | creates a request or checks the account out |
| Secrets Safe | the secret's `SecretValueModifiedOn` (or `ModifiedOn` on older servers) | asks the vault to decrypt, or reads the value |
| Workload Credentials | the static secret's `version` from `/static/{name}/metadata` | returns the secret value |

If a Safe does not report a marker (for example an old Password Safe without `LastChangeDate`), the gateway cannot know the value is current,
so after the TTL it simply reads again. This is tested; it never guesses.

### Each consumer judges freshness for itself
Connectors that read the same secret share one cached copy, but each applies **its own TTL**. A connector with a 10-second TTL never receives a
value older than 10 seconds just because another connector with a 5-minute TTL cached it. A connector with caching `off` neither reads nor
writes the cache, so it always sees the Safe's current value and never disturbs the others.

### Dynamic secrets (leases)
A Workload Credentials dynamic secret is a lease that the Safe says is reusable until it expires, so the gateway always reuses it until then
(30 seconds early), whatever the TTL, and revokes it on shutdown, clear or replacement. `refresh_ahead` can mint the next lease before the old one ends.

## Choosing a TTL

| Secret | Suggested |
|---|---|
| Read-only API token, rarely rotated (GitHub, Slack, Stripe) | `5m` to `1h`, with `refresh_ahead` |
| Workload Credentials static secret | `1m` to `15m` (the marker check makes the re-validation cheap) |
| Password Safe managed account that **rotates** | at most the shortest rotation interval, often `off`; leave `conditional` on so a rotation is noticed after the TTL |
| Anything where a stale value is dangerous | `off` |

Remember that a value can be stale for up to one TTL after the secret changes in the Safe. The marker check closes that gap only at the moment the TTL
runs out. Use **Clear** (below) after an emergency rotation.

For Password Safe, caching also removes check-out churn: with `rotate on release` accounts, every uncached request is a check-out and a check-in
that may rotate the password, which a cache avoids.

## Seeing and clearing the cache

The console's **Cache** tab shows how many requests were served from cache, how many read the Safe, background refreshes and errors; the
cached values (Safe, which secret, age, hits; never the value); and the **effective policy** of every Safe, connector and CCP account, marking overrides.
**Clear** drops one Safe's values (or all of them), wipes them and revokes any leases; it is recorded in the audit log with who did it.

## Saving a change keeps the cache warm

Saving in the console reloads the configuration. The cache for every Safe whose **connection details did not change** is carried over, so editing a connector
does not force every secret to be read again (or, for Password Safe, force new check-outs). Changing a Safe's connection details starts that Safe cold.
Changing only cache settings keeps the cached values.

## Running more than one gateway

Each gateway process has its **own** in-memory cache, so the Safes see roughly one read per secret per TTL **per gateway**. Plan TTLs and rate-limit budgets
with the number of instances in mind.
