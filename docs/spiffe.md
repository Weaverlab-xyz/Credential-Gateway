# SPIFFE identity: callers that carry an SVID

A workload that gets its identity from [SPIRE](https://spiffe.io) (or any SPIFFE issuer) can be matched by **SPIFFE ID** whichever kind of SVID it presents, with no certificate authority file to export and no key set to copy around. The gateway follows the trust domain's *bundle*, so SPIRE's key and CA rotation needs no change here.

- **X.509-SVID** over mutual TLS, on the CCP listener and the reverse-proxy listener.
- **JWT-SVID** sent as `Authorization: Bearer <jwt>`, on every listener that reads a bearer token (CCP, reverse proxy, injecting proxy).

The first half of this page is the *caller* side with bundles fetched from a bundle endpoint or a file. [The gateway's own SVID and live bundles](#the-gateways-own-svid-and-live-bundles-the-workload-api) (below) covers the gateway getting its own identity, and its bundles, from a SPIRE agent. How the gateway signs in to a Workload Credentials Safe with a SPIRE JWT-SVID is [its own section](#signing-in-to-a-workload-credentials-safe-with-a-jwt-svid). The generic `cert_uri` and `jwt:` rules in [caller-identity.md](caller-identity.md) keep working; use this page when you want rotation handled for you. A default SPIRE JWT-SVID has no `iss` claim, which is why the `jwt:` rule (it needs an issuer) cannot verify it and this one can.

## Set it up

1. **Say which trust domains you trust, and where their bundles come from.** One source per trust domain:

   ```yaml
   spiffe:
     jwt_audience: ccgateway          # the aud a JWT-SVID must carry (default ccgateway)
     trust_domains:
       - name: dashboard.example.com
         bundle_endpoint: https://spire.example.com:8443   # SPIFFE bundle endpoint
         # bootstrap_bundle: /etc/spire/bootstrap.json     # https_spiffe profile: a bundle file that authenticates the endpoint
         # endpoint_id: spiffe://dashboard.example.com/spire/server   # (default shown)
         # ca_file: /etc/spire/endpoint-ca.pem             # https_web profile behind a private CA
         # max_stale: 24h                                  # default; "off" never stops trusting a bundle
       - name: partner.example
         bundle_file: /run/spire/partner-bundle.json       # a file that something else keeps current
   ```

   A `bundle_endpoint` must be `https`. The gateway polls it at the interval the server suggests, keeps the last good bundle if the endpoint goes away, and **stops trusting the trust domain** once the bundle is older than `max_stale`. A `bundle_file` is checked every few seconds and reloaded when it changes. A gateway that starts while the endpoint is down comes up and trusts nobody from that domain until the first bundle arrives.

2. **Write callers by SPIFFE ID.** An exact ID, or a prefix that ends in `/` (so `spiffe://dashboard.example.com/agent/` cannot match `.../agent-admin/...`). The ID must be in a trust domain you listed:

   ```yaml
   callers:
     - name: planner
       spiffe: {id: ["spiffe://dashboard.example.com/agent/planner"]}
     - name: agents
       spiffe: {id_prefix: ["spiffe://dashboard.example.com/agent/"]}
       # combine with cidrs: or others if you like: every identifier you set must match
   ```

3. **For X.509-SVIDs, a client CA is not needed.** With a `spiffe` section, the CCP and reverse listeners trust the bundles' roots at the TLS handshake (alongside `client_ca`, if you set one) and accept, but do not require, a client certificate, so token callers still work.

4. **Ask SPIRE for the right audience.** A JWT-SVID must be fetched with the audience in `jwt_audience`, for example `spire-agent api fetch jwt -audience ccgateway`.

## What is checked

| | |
|---|---|
| JWT-SVID | Signature against the trust domain's JWT keys in the bundle, expiry, audience, and that the subject is a SPIFFE ID in a trust domain you listed. The signing algorithm comes from the SPIFFE JWT-SVID specification as implemented by go-spiffe. |
| X.509-SVID | The chain against **its own trust domain's** bundle (not just any bundle), a leaf that is not a CA, one SPIFFE ID in the URI SAN, and validity. A certificate from one trust domain cannot claim an ID in another. |
| Existing `cert_uri` rules | A certificate whose SPIFFE ID is in a trust domain you listed must verify against that domain's bundle, or it matches nothing, so a look-alike from the shared handshake pool cannot match an old rule. |
| With a `jwt` rule too | Both must match: the SVID proves the device or workload, the token the person. Access ends when the first of them expires. The audit actor's `subject` is then the person and `spiffe_id` the device. See [the device agent design](design/device-agent.md). |
| Lifetime | The SVID's expiry ends an open reverse-proxy stream, like any other expiring caller. |
| Audit | The actor is the SPIFFE ID, with `via` set to `spiffe-x509` or `spiffe-jwt`. |

## Helm

```yaml
spiffe:
  jwt_audience: ccgateway
  trust_domains:
    - {name: dashboard.example.com, bundle_endpoint: "https://spire.example.com:8443"}
callers:
  - name: planner
    spiffe: {id: ["spiffe://dashboard.example.com/agent/planner"]}
```

Mount any `bundle_file`, `bootstrap_bundle` or `ca_file` with `extraVolumes` and `extraVolumeMounts`. Turning `spiffe` on or off restarts the pods (the listener setup changes); editing trust domains and callers afterwards reloads live.

## The gateway's own SVID and live bundles (the Workload API)

With a SPIRE agent (or any SPIFFE Workload API) next to the gateway, the gateway can take its **own X.509-SVID** and the **live trust bundles** from it. Listeners then present the SVID, rotated automatically, and callers are verified against the agent's current bundles, own and federated, so no certificate files, `client_ca` or `trust_domains` entries are needed.

```yaml
spiffe:
  workload_api: unix:///run/spire/agent.sock   # the agent's socket (Linux and macOS)
  # jwt_audience: ccgateway
  # trust_domains: [...]                       # optional: still honoured, alongside the agent's bundles
ccp:
  listen: ":8443"
  tls_spiffe: true          # instead of tls_cert and tls_key
reverse:
  listen: ":8444"
  tls_spiffe: true
callers:
  - name: agents
    spiffe: {id_prefix: ["spiffe://example.org/agent/"]}   # any trust domain the agent vouches for
```

- **Register the gateway** with SPIRE like any workload (a selector for its pod or process) so the agent issues it an SVID. Its SPIFFE ID is up to you, for example `spiffe://example.org/ns/gateway/sa/credential-gateway`.
- **One watch per process.** The gateway opens a single Workload API watch for the X.509 context (its SVID plus every bundle the agent hands out) and one for JWT bundles, shared by all listeners. A configuration reload that leaves the `spiffe` section unchanged keeps them; a changed section replaces them without a restart. Adding `tls_spiffe` to a listener is a listener change and needs a restart, like any listener setting.
- **Clients verify the gateway by SPIFFE ID.** The SVID names the gateway, so a client that authorizes a specific ID (go-spiffe `AuthorizeID`, an Envoy `match_typed_subject_alt_names`, ...) rejects an impostor with a valid certificate from the same CA. Clients still need the trust domain's bundle to check it.
- **Caller verification.** An X.509-SVID presented by a caller must chain to the bundle of *its own* trust domain as the agent reports it; a JWT-SVID is checked against the agent's JWT bundle for the subject's trust domain. A trust domain the agent does not vouch for matches nothing. `client_ca` and bundle files or endpoints still work alongside, for callers outside SPIRE. When a trust domain is both listed under `trust_domains` and known to the agent, the listed source is used while it is current and the agent's bundle otherwise.
- **Caller rules with a Workload API** accept any well-formed trust domain in `spiffe.id` and `id_prefix`, because the set of federated domains is learned at run time. Without `workload_api` the ID must be in a listed trust domain, as before.

**It fails closed.** Until the agent has delivered the first SVID, every TLS connection to a `tls_spiffe` listener fails the handshake and `/readyz` returns 503 (so Kubernetes sends no traffic). If the agent goes away the gateway keeps serving with the last SVID and bundles it has, and keeps retrying; once that SVID's own expiry passes, `tls_spiffe` listeners refuse connections and `/readyz` returns 503 until a new one arrives. A gateway whose agent never answers therefore never becomes ready: check the socket path and the registration entry (the log reports each failed watch). The same applies when `workload_api` is set only for bundles and no listener uses `tls_spiffe`: readiness waits for the first SVID, so register the gateway either way.

**Metrics** (on the ops listener, see [operations.md](operations.md)): `ccgateway_spiffe_svid_expiry_timestamp_seconds` (when the gateway's current SVID expires; alert when `time()` approaches it, which means rotation has stopped) and `ccgateway_spiffe_bundle_updates_total{source}` (`workload_api`, `endpoint`, `file`; the Workload API source counts only real changes to the set of CA certificates, not SVID rotations).

**Platforms.** Linux and macOS first. go-spiffe accepts `unix://` addresses on those platforms only; on Windows it accepts `tcp://<ip>:<port>` and `npipe:` addresses, so a Windows gateway fails validation with a clear message if given a `unix://` socket. The gateway has no built-in default socket address (you name it), so there is no platform-specific default to get wrong. Windows builds compile and are vetted in CI, but the Workload API was not run on Windows.

**Kubernetes.** Mount the agent's socket directory into the pod, preferably with the SPIFFE CSI driver; the chart does it for you, see [kubernetes.md](kubernetes.md#spiffe-the-gateways-own-svid).

## Signing in to a Workload Credentials Safe with a JWT-SVID

The gateway can sign in to a Workload Credentials Safe with a JWT-SVID issued by your SPIRE server, so no token or PAT is provisioned at all. This needs **no gateway code**: SPIRE's [spiffe-helper](https://github.com/spiffe/spiffe-helper) fetches a JWT-SVID from the Workload API and keeps it fresh in a file, and the Safe's `token_file` points at that file.

```
SPIRE agent --Workload API--> spiffe-helper --writes--> /…/token <--read on every call-- gateway --Bearer--> Workload Credentials
```

### What this depends on outside the gateway

**Workload Credentials must accept the SVID.** The gateway only presents it. Both of these must be true at your site, and neither can be checked from here:

1. **Workload Credentials trusts SPIRE as an OIDC issuer.** It validates a workload token by fetching the issuer's OIDC discovery document and keys, so the SVID needs an `iss` claim and the issuer URL must be reachable *by the Workload Credentials service*. A default SPIRE JWT-SVID has **no `iss`**: set `jwt_issuer` in the SPIRE server's `server.conf` to the public URL of [SPIRE's OIDC discovery provider](https://github.com/spiffe/spire/tree/main/support/oidc-discovery-provider), run that provider where Workload Credentials can reach it over HTTPS (it serves `/.well-known/openid-configuration` and the keys), and register that issuer URL in Pathfinder.
2. **The SVID's `sub` (its SPIFFE ID, for example `spiffe://example.org/ns/gateway/sa/credential-gateway`) is granted read access** to only the secrets the gateway should serve, and the token's **audience is your site ID**.

If your site does not accept SPIRE as an issuer, this does not work, and the alternatives are the platform's own identity token ([kubernetes.md](kubernetes.md)) or a PAT.

### spiffe-helper

Register the helper's workload (in Kubernetes the gateway pod's own entry is enough, since the sidecar shares its pod and service account), then configure the helper with one JWT-SVID whose audience is the site ID:

```hcl
agent_address = "/run/spire/sockets/agent.sock"
cert_dir = "/svid"
daemon_mode = true
jwt_svids = [
  {
    jwt_audience = "<your Workload Credentials site ID>"
    jwt_svid_file_name = "token"
  }
]
```

The helper writes `/svid/token` and renews it before it expires (SPIRE's default lifetime is five minutes). Check the option names against the spiffe-helper version you run; they have changed between releases.

The gateway side is an ordinary Safe:

```yaml
providers:
  - name: wlc
    type: workloadcreds
    site_id: <your Workload Credentials site ID>
    token_file: /svid/token
    cache_ttl: 5m
```

### Kubernetes

The chart can add the helper as a sidecar that writes the token into a memory-backed volume shared with the gateway (read-only there). It reuses the agent socket from `spiffe.workloadApi` (see [kubernetes.md](kubernetes.md#spiffe-the-gateways-own-svid)):

```yaml
spiffe:
  workloadApi:
    socket: unix:///spiffe-workload-api/spire-agent.sock
    mount: {type: csi}
spiffeHelper:
  enabled: true
  image:
    repository: <the spiffe-helper image you have chosen>
    tag: <a tag or digest you have checked>
  audience: <your Workload Credentials site ID>
safes:
  - name: wlc
    type: workloadcreds
    site_id: <your Workload Credentials site ID>
    token_file: /var/run/secrets/spiffe-jwt/token
```

The chart has **no default image**: it refuses to render until `image.repository` and `image.tag` are set, so nothing is pulled that you did not choose. If the image's entrypoint is not the helper binary, set `spiffeHelper.command`. The helper needs a unix socket with a mounted directory (`csi` or `hostPath`), an `audience`, and a `mountPath` different from `workloadIdentity.mountPath` if both are on. `ci/spiffe-helper-values.yaml` is the tested example.

### Docker Compose

Next to the VM Dashboard's `docker-compose.spire.yml` (which runs the SPIRE server and agent), add the helper and the gateway sharing the agent's socket volume and a token volume. The service and volume names below are examples; use the ones in your file:

```yaml
services:
  spiffe-helper:
    image: <the spiffe-helper image you have chosen>
    command: ["-config", "/etc/spiffe-helper/helper.conf"]   # drop if the image's entrypoint is already the helper
    volumes:
      - spire-agent-socket:/run/spire/sockets:ro   # the volume your SPIRE agent writes its socket to
      - ./spiffe-helper.conf:/etc/spiffe-helper/helper.conf:ro
      - svid-token:/svid
  gateway:
    image: ghcr.io/weaverlab-xyz/credential-gateway:<version>
    volumes:
      - ./config.yaml:/etc/ccgateway/config.yaml:ro
      - svid-token:/svid:ro
volumes:
  svid-token:
```

Register the helper's workload with SPIRE with a selector the helper will match, for example `spire-server entry create -parentID <agent id> -spiffeID spiffe://example.org/gateway -selector docker:label:com.example:gateway -jwtSVIDTTL 300`. Two caveats: the helper's UID needs to be able to write the volume and the gateway's UID to read it (spiffe-helper writes the token with mode 0600, so run both as the same UID), and the agent socket must be readable by the helper.

### How it behaves

The token file is read on **every call** to the Safe, so rotation needs no restart (the gateway's tests cover a file replaced between calls). Renewal has been watched with a real helper; the failure cases below are read from the code:

- **File missing** (the helper has not fetched a token yet, or the volume is not shared): the call fails with `read token_file: ...` and the caller gets an error, not a deny. Calls succeed once the file appears; nothing needs a restart. Cached values keep being served within `cache_ttl` (and `cache_stale_if_error`), so a short gap behind a warm cache is invisible.
- **Token expired** (the helper stopped renewing): the Safe returns 401 and the gateway reports an unauthorized error. It is not retried and it does not cache the failure.
- **Empty or half-written file:** an empty file is sent as an empty bearer token and is refused with a 401. If the helper writes in place rather than replacing the file, a call can land mid-write and fail once; the next call is fine.
- Pod readiness (`/readyz`) does not depend on the token, so a misconfigured sidecar shows as failing Safe calls, not as pods that never become ready.

### Test it against your site

Run these in order; the first one that fails tells you which part is wrong.

1. **The helper gets a token.** `cat /svid/token` (in Kubernetes, `kubectl exec <pod> -c gateway -- cat /var/run/secrets/spiffe-jwt/token`) should print a JWT. Empty, absent, or the helper logging "no identity issued": the SPIRE entry does not match the helper's workload.
2. **The token has the right claims.** Decode the payload (`cut -d. -f2 /svid/token | base64 -d`, tidy the padding if needed): `aud` must be exactly your site ID, `sub` the SPIFFE ID you granted access, and `iss` your OIDC discovery provider's URL. **No `iss`** means `jwt_issuer` is not set on the SPIRE server. A different `aud` means `jwt_audience` is wrong.
3. **The issuer is reachable by Workload Credentials.** `curl <iss>/.well-known/openid-configuration` from the public internet (or wherever Workload Credentials runs) must return JSON whose `issuer` equals `iss`, and its `jwks_uri` must return the keys. A private address, a certificate Workload Credentials does not trust, or a mismatched `issuer` shows up in the next step as a 401.
4. **The Safe accepts it.** In the console: **Safes**, then **Test connection** on the Safe, or `ccgateway check` against the config. Then read one secret through the gateway.
   - **401 unauthorized:** the issuer is not registered in Pathfinder, cannot be reached, `iss`/`aud` do not match, or the token expired (check the helper is renewing).
   - **403 forbidden:** the token is accepted but the `sub` has no access to that secret: grant the SPIFFE ID read on it.
   - **404 not found:** the identity works; the secret path is wrong.
   - **`read token_file: ...`:** the volume is not shared, the path differs, or the helper has not written yet.
5. **Rotation.** Lower the entry's JWT TTL (`-jwtSVIDTTL 120`), wait for the file's contents to change, and read a secret again. It should keep working without a restart.

## Trying it against a SPIRE server

The VM Dashboard's `docker-compose.spire.yml` is a ready test bed. In outline:

1. Start SPIRE and note the trust domain and the bundle endpoint address (or write the bundle to a file with `spire-server bundle show -format spiffe > bundle.json`).
2. Add the `spiffe` section and a caller as above; start the gateway; run `ccgateway check -offline` on the config.
3. Register a workload entry, then fetch an SVID: `spire-agent api fetch jwt -audience ccgateway -spiffeID <id>`.
4. Call the gateway with it: `curl -H "Authorization: Bearer $JWT" https://gateway:8443/...`. The audit log shows the SPIFFE ID as the actor.
5. For the Workload API: register the gateway, set `workload_api` and `tls_spiffe: true`, and start it. `/readyz` turns 200 once the SVID arrives. Check the served certificate with `openssl s_client -connect gateway:8443 | openssl x509 -noout -ext subjectAltName` (the gateway's SPIFFE ID), shorten the entry's TTL (`spire-server entry update ... -x509SVIDTTL 120`) and watch the serial number change without a restart, and watch `ccgateway_spiffe_svid_expiry_timestamp_seconds` move.
6. Rotate or revoke: delete the registration entry and wait for the SVID to expire; rotate the server's keys and watch the next bundle refresh (the gateway logs when a bundle cannot be refreshed).

## What has been tested

Tested here with generated SVIDs and bundles: valid, expired, wrong-audience and unknown-key JWT-SVIDs; X.509 SVIDs that are expired, CA-flagged, from another authority or claiming another trust domain's ID; the prefix boundary; key rotation through a bundle file and a bundle endpoint; an endpoint that goes away (last bundle kept, then dropped at `max_stale`); and a SPIFFE caller reaching the reverse proxy over mutual TLS and with a bearer JWT-SVID, with the Safe's token injected.

The Workload API path is tested against a fake Workload API (a small gRPC server in `internal/spiffe/spiffetest` that pushes SVIDs and bundles to open streams): not ready and refusing handshakes before the first SVID, ready after it, SVID rotation and CA rotation followed with the listener still up (also with the real `ccgateway` binary), the bundle counter ignoring SVID-only rotations, client certificates and JWT-SVIDs from the agent's own and federated trust domains accepted and an unlisted one refused, and the expiry gauge.

**Against real SPIRE** (SPIRE 1.17.0 on Linux, two federated trust domains, join-token nodes, unix workload attestation, SVIDs of one minute; run by hand, not in CI), with one gateway per bundle source (`workload_api`, `bundle_file`, `https_spiffe` `bundle_endpoint`):

- X.509-SVIDs and JWT-SVIDs accepted from both trust domains; a registered workload outside the prefix, a wrong audience and a junk token refused with 403.
- Before its entry exists the gateway answers `/readyz` with 503 and refuses handshakes; about 5 seconds after registration it was ready.
- The gateway's SVID was renewed, and SPIRE's X.509 and JWT authorities rotated, with 382 calls in a row succeeding.
- After an authority was revoked, credentials it had signed were refused within 3 seconds with `workload_api` and `bundle_endpoint` (the server's `refresh_hint` was 10 seconds). With `bundle_file` they stay valid **until someone replaces the file**.
- With the agent stopped, or the gateway's entry deleted, calls work until the SVID expires, then `/readyz` is 503 and handshakes fail; it recovered by itself about 10 seconds after the agent or entry coming back.
- The real spiffe-helper (0.12.4) with the configuration above renewed a 40-second token while calls kept working. The Safe was a stand-in that checked the token's signature, issuer and audience through SPIRE's own OIDC discovery provider. SPIRE signed it with **ES384** by default, so check that Workload Credentials accepts that (or set `jwt_key_type` on the SPIRE server).
- The prototype [device agent](design/device-agent.md) with a device SVID from the real agent and a stand-in identity provider.

That run found two bugs, now fixed: a listener with `tls_cert`/`tls_key` refused every connection once a `spiffe` section was set, and `/readyz` stayed 200 after the gateway's SVID had expired.

**Not yet tried with the real thing:** signing in to a real Workload Credentials site with a SPIRE JWT-SVID, the SPIFFE CSI driver and the chart's mount and sidecar in a real cluster, the `https_web` bundle endpoint profile against SPIRE, node attestation other than join tokens, and the Workload API on Windows.
