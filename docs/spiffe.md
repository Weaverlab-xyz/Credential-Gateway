# SPIFFE identity: callers that carry an SVID

A workload that gets its identity from [SPIRE](https://spiffe.io) (or any SPIFFE issuer) can be matched by **SPIFFE ID** whichever kind of SVID it presents, with no certificate authority file to export and no key set to copy around. The gateway follows the trust domain's *bundle*, so SPIRE's key and CA rotation needs no change here.

- **X.509-SVID** over mutual TLS, on the CCP listener and the reverse-proxy listener.
- **JWT-SVID** sent as `Authorization: Bearer <jwt>`, on every listener that reads a bearer token (CCP, reverse proxy, injecting proxy).

The first half of this page is the *caller* side with bundles fetched from a bundle endpoint or a file. [The gateway's own SVID and live bundles](#the-gateways-own-svid-and-live-bundles-the-workload-api) (below) covers the gateway getting its own identity, and its bundles, from a SPIRE agent. How the gateway signs in to a Safe is a separate topic (not covered yet). The generic `cert_uri` and `jwt:` rules in [caller-identity.md](caller-identity.md) keep working; use this page when you want rotation handled for you. A default SPIRE JWT-SVID has no `iss` claim, which is why the `jwt:` rule (it needs an issuer) cannot verify it and this one can.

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

**It fails closed.** Until the agent has delivered the first SVID, every TLS connection to a `tls_spiffe` listener fails the handshake and `/readyz` returns 503 (so Kubernetes sends no traffic). If the agent goes away the gateway keeps serving with the last SVID and bundles it has, and keeps retrying; it stops presenting an SVID once that SVID's own expiry passes. A gateway whose agent never answers therefore never becomes ready: check the socket path and the registration entry (the log reports each failed watch). The same applies when `workload_api` is set only for bundles and no listener uses `tls_spiffe`: readiness waits for the first SVID, so register the gateway either way.

**Metrics** (on the ops listener, see [operations.md](operations.md)): `ccgateway_spiffe_svid_expiry_timestamp_seconds` (when the gateway's current SVID expires; alert when `time()` approaches it, which means rotation has stopped) and `ccgateway_spiffe_bundle_updates_total{source}` (`workload_api`, `endpoint`, `file`; the Workload API source counts only real changes to the set of CA certificates, not SVID rotations).

**Platforms.** Linux and macOS first. go-spiffe accepts `unix://` addresses on those platforms only; on Windows it accepts `tcp://<ip>:<port>` and `npipe:` addresses, so a Windows gateway fails validation with a clear message if given a `unix://` socket. The gateway has no built-in default socket address (you name it), so there is no platform-specific default to get wrong. Windows builds compile and are vetted in CI, but the Workload API was not run on Windows.

**Kubernetes.** Mount the agent's socket directory into the pod, preferably with the SPIFFE CSI driver; the chart does it for you, see [kubernetes.md](kubernetes.md#spiffe-the-gateways-own-svid).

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

**Not yet tried with the real thing:** a real SPIRE server and agent (including the Workload API's behaviour when no entry matches, and agent restarts), the https_spiffe bundle endpoint profile against SPIRE (covered by the library, not by a test here), federation between trust domains against a real federated deployment, the SPIFFE CSI driver and the chart's mount in a real cluster, and the Workload API on Windows.
