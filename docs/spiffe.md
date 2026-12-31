# SPIFFE identity: callers that carry an SVID

A workload that gets its identity from [SPIRE](https://spiffe.io) (or any SPIFFE issuer) can be matched by **SPIFFE ID** whichever kind of SVID it presents, with no certificate authority file to export and no key set to copy around. The gateway follows the trust domain's *bundle*, so SPIRE's key and CA rotation needs no change here.

- **X.509-SVID** over mutual TLS, on the CCP listener and the reverse-proxy listener.
- **JWT-SVID** sent as `Authorization: Bearer <jwt>`, on every listener that reads a bearer token (CCP, reverse proxy, injecting proxy).

This is for the *caller* side. The gateway's own identity and how it signs in to a Safe are separate topics (not covered yet). The generic `cert_uri` and `jwt:` rules in [caller-identity.md](caller-identity.md) keep working; use this page when you want rotation handled for you. A default SPIRE JWT-SVID has no `iss` claim, which is why the `jwt:` rule (it needs an issuer) cannot verify it and this one can.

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

## Trying it against a SPIRE server

The VM Dashboard's `docker-compose.spire.yml` is a ready test bed. In outline:

1. Start SPIRE and note the trust domain and the bundle endpoint address (or write the bundle to a file with `spire-server bundle show -format spiffe > bundle.json`).
2. Add the `spiffe` section and a caller as above; start the gateway; run `ccgateway check -offline` on the config.
3. Register a workload entry, then fetch an SVID: `spire-agent api fetch jwt -audience ccgateway -spiffeID <id>`.
4. Call the gateway with it: `curl -H "Authorization: Bearer $JWT" https://gateway:8443/...`. The audit log shows the SPIFFE ID as the actor.
5. Rotate or revoke: delete the registration entry and wait for the SVID to expire; rotate the server's keys and watch the next bundle refresh (the gateway logs when a bundle cannot be refreshed).

## What has been tested

Tested here with generated SVIDs and bundles: valid, expired, wrong-audience and unknown-key JWT-SVIDs; X.509 SVIDs that are expired, CA-flagged, from another authority or claiming another trust domain's ID; the prefix boundary; key rotation through a bundle file and a bundle endpoint; an endpoint that goes away (last bundle kept, then dropped at `max_stale`); and a SPIFFE caller reaching the reverse proxy over mutual TLS and with a bearer JWT-SVID, with the Safe's token injected.

**Not yet tried with the real thing:** a real SPIRE server and agent, the https_spiffe bundle endpoint profile against SPIRE (covered by the library, not by a test here), and federation between trust domains.
