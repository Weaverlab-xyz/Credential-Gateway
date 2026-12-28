# Post-quantum readiness

This page says what the gateway does today about quantum-computer risk, what you can configure, and what depends on others. Nothing here is a certification. Anything marked **unverified** has not been tested by this project: confirm it with the vendor before relying on it.

## Two different risks

| Risk | What an attacker does | Status |
|---|---|---|
| **Harvest now, decrypt later** (key exchange) | Records encrypted traffic today and decrypts it once a quantum computer exists. Credentials in transit are the target. | Addressed by hybrid ML-KEM key exchange. Go's TLS library offers it by default. |
| **Forged signatures and certificates** | Needs a quantum computer *at the time of the attack*, so there is nothing to harvest. Breaks RSA/ECDSA certificates, JWT signatures, CA keys. | Not solvable by the gateway alone: post-quantum certificates are not usable in Go's `crypto/x509` or the public web PKI yet. The work is crypto-agility and watching the ecosystem. |

## Key exchange (the urgent part)

The gateway is built with a Go toolchain whose `crypto/tls` offers the hybrid **X25519MLKEM768** key exchange (X25519 plus ML-KEM-768) by default, on TLS 1.3, for both servers and clients. The gateway sets no `CurvePreferences` or `CipherSuites` anywhere, so it inherits that. `MinVersion` is TLS 1.2, which does not prevent hybrid: it is used whenever both ends speak TLS 1.3 and support it.

This is checked by a test (`internal/tlsutil`): a handshake built the way the gateway builds its connections must negotiate `X25519MLKEM768`. If a future toolchain change turns that off, the test fails.

A hybrid exchange is only negotiated when **both ends** support it:

| Connection | Gateway side | Needs from the other end |
|---|---|---|
| Callers to the CCP endpoint, admin console | Offers hybrid (server) | A client that offers it (a current Go, Chrome, Firefox, OpenSSL 3.5+ with the default groups; check yours). |
| Gateway to Safes (Password Safe, Secrets Safe, Workload Credentials), ServiceNow, identity providers, audit sinks | Offers hybrid (client) | The server or its load balancer must support it. **Unverified for BeyondTrust and for identity providers: confirm with the vendor.** Otherwise the connection falls back to classical X25519 with no error. |
| Callers to the injecting proxy | The proxy listener is plain HTTP; put TLS in front of it | Whatever terminates TLS there. |
| Proxy to upstream APIs (MITM and plain) | Offers hybrid (client) | The upstream API. |
| Client to the MITM tunnel | Offers hybrid (server) | A client that offers it. |

A TLS-terminating load balancer in front of the gateway makes the load balancer's TLS settings the ones that count for callers.

### The `tls.key_exchange` setting

```yaml
tls:
  key_exchange: default   # default | classical-only | pq-required
```

| Value | Effect |
|---|---|
| `default` (or unset) | Go's defaults: hybrid where both ends support it. **Recommended.** The gateway pins nothing, so new groups arrive with toolchain upgrades. |
| `classical-only` | Offers only X25519, P-256 and P-384. An escape hatch for a firewall or load balancer that mishandles the larger ClientHello a hybrid key share makes. Turning it on gives up protection against harvest-now-decrypt-later for every connection. |
| `pq-required` | Offers only X25519MLKEM768 and requires TLS 1.3, on every listener and every outbound connection. A peer that cannot do it **fails to connect**. Use it only where you control both ends, or to find out which dependencies are not ready. |

It applies to the whole process and needs a restart (it is not re-read by `watch_config`). The gateway logs the policy at startup when it is not `default`.

### Checking it yourself

Against the CCP endpoint, with OpenSSL 3.5 or later (older versions do not know the group):

```powershell
openssl s_client -connect gateway.example.com:8443 -groups X25519MLKEM768 -tls1_3 </dev/null
```

The output shows `Negotiated TLS1.3 group: X25519MLKEM768` when it worked. To see what an outbound destination does, set `key_exchange: pq-required` in a test deployment and watch which connections fail.

## Signatures and certificates (not ready: be agile)

| Item | Algorithm today | Where it is set | Can change without a code change? | Depends on |
|---|---|---|---|---|
| Listener certificates (CCP, admin, reverse proxy) | Your choice (RSA or ECDSA) | `tls_cert`, `tls_key` | Yes: swap the files | Your CA, and PQ certificates being usable in Go and in clients (not yet) |
| MITM CA and per-host certificates | ECDSA P-256, SHA-256 | Your CA files; `ccgateway init` and the lab generator create P-256 | The CA, yes (supply your own key). The generated type, no | Go `crypto/x509`; clients' trust stores |
| Caller client certificates (mTLS) | Whatever your CA issues | `client_ca` | Yes | Your CA |
| Caller identity tokens (JWT) | RS256, RS384, RS512, ES256, ES384, PS256 by default | `jwt.algs` on the caller | **Yes**: narrow it, or add ES512, PS384, PS512, EdDSA | The issuer (Kubernetes, cloud, CI). **Unverified: when each will offer post-quantum signatures.** The gateway cannot accept an algorithm its JOSE library cannot verify |
| Admin sign-in (OIDC) | Per the identity provider | `admin.oidc` | n/a | The identity provider |
| Audit log hash chain | SHA-256 | fixed | No, and none is needed | Quantum attacks do not break SHA-256 collision or preimage resistance in practice; no action. |
| Release signatures | Sigstore keyless (cosign) | `.github/workflows/release.yml` | n/a | Sigstore's own post-quantum plans. **Unverified.** Nothing to do in this project today. |
| Secrets held in memory or on disk | None stored; the gateway keeps only env var names and file paths | | | |

### What to do now

1. Keep the toolchain current: that is what brings new key-exchange groups.
2. Leave `tls.key_exchange` at `default`.
3. Ask your vendors (BeyondTrust for the Safes, your identity providers, your load balancer vendor) whether their TLS endpoints negotiate hybrid ML-KEM, and when they will offer post-quantum certificates and token signatures. Record the answers; this page cannot.
4. Keep certificate lifetimes short and automate renewal, so a move to post-quantum certificates later is a re-issue, not a project.
5. Use `jwt.algs` to accept only the algorithm your issuer actually signs with.

## What is deliberately left alone

- No curve or cipher pinning by default.
- TLS 1.2 stays the minimum, so existing callers keep working. Raise it with your load balancer if you want TLS 1.3 only.
- No post-quantum signature or certificate support, because there is nothing in the toolchain to build it on yet.
- No hybrid-negotiation metrics yet; use the OpenSSL check above.

## Not verified by this project

- Hybrid key exchange against any real BeyondTrust service or identity provider.
- Behavior behind specific load balancers and inspecting firewalls.
- Which clients you run offer hybrid key exchange.
- Any vendor's post-quantum roadmap.
