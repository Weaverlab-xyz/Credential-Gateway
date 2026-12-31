# Design: a device agent for MCP clients

**Status: proposed, for review. Nothing described under "To build" exists yet.**

## Goal

When a chatbot on someone's computer makes an MCP call, the gateway should serve it only if **both** are proven:

- **the person**, by the OIDC access token the MCP client already gets ([mcp-oidc.md](../mcp-oidc.md)), and
- **the device**, by an X.509-SVID that SPIRE issued to that computer ([spiffe.md](../spiffe.md)).

A stolen user token is then useless on another computer, and an enrolled computer is useless without a signed-in user.

## How it works

```
 the user's computer
 ┌──────────────────────────────────────────────────────┐
 │ chatbot ──http://127.0.0.1:7443/pathfinder──► agent   │      mutual TLS (device SVID)
 │           Authorization: Bearer <user's OIDC token>   ├──────────────────────────────────► gateway ──► MCP server
 │                               SPIRE agent ──SVID──►┘  │      Authorization: <user's token>         <Safe's token>
 └──────────────────────────────────────────────────────┘
```

1. The chatbot's MCP server URL points at the device agent on loopback.
2. The device agent gets the device's SVID from the local SPIRE agent and keeps it in memory.
3. It relays the call to the gateway's reverse listener over mutual TLS and leaves the user's `Authorization` header alone. It never stores or logs that token.
4. The gateway checks the certificate and the token, then swaps in the MCP server's token from the Safe, as it does now.

The device agent decides nothing. A tampered one can only fail to prove the device.

The gateway side is one caller with both rules. Every identifier on a caller must match:

```yaml
callers:
  - name: staff-on-managed-device
    spiffe: {id_prefix: ["spiffe://example.org/device/"]}
    jwt:
      issuer: https://login.example.com/tenant/v2.0
      audience: gateway-mcp
      claims: {groups: [mcp-users]}
```

List **only** this caller on the connector. A second caller with just a `jwt` rule would let the same user in without the device.

## What works today

`TestADeviceSVIDAndAPersonsTokenAreBothRequired` shows that the person alone, the device alone, another person, a non-device SVID and a certificate from another authority are all refused, and that access ends when the first of the two credentials expires.

## To build

**Gateway**

1. **Audit both.** The actor's `subject` becomes the user, and the SPIFFE ID is lost. Add `device` to the actor.
2. **Answer a missing device correctly.** A signed-in user without a valid device currently gets `401 invalid_token`, which sends the client to sign in again, possibly in a loop. Return `403` when the token is good and only the device proof is missing, and record that reason in the audit log.

**Device agent** (`cmd/ccgateway-agent`, a separate small binary, so no gateway server code is installed on laptops)

3. A loopback-only listener that relays requests and streams to one configured gateway. It is not a general proxy.
4. The SVID from the Workload API, using the `workload_api` support from Phase 2. With no SVID it refuses calls with a clear local error.
5. The gateway's identity checked by SPIFFE ID, or by an ordinary CA.
6. OAuth discovery rewritten for the local URL. The gateway advertises its public address as `resource`, but the client was given a loopback address, and the two are expected to agree.
7. `Host` and `Origin` checks, so that a web page cannot reach the listener by DNS rebinding.
8. A `check` command, service installation for each platform, release builds and docs.

## Limits

- **Only clients that call MCP servers from the computer are covered.** Some hosted chatbots call remote MCP servers from the vendor's cloud. Those calls never touch the user's computer, so no local agent can vouch for them.
- **It proves enrolment, not health.** An SVID says "this is a computer we enrolled". It says nothing about patching, disk encryption or malware. Posture would have to control whether the SVID is issued or renewed.
- **Any program on the computer can use the loopback port.** It would still need the user's token. Malware running as the user can get both.
- **Device and user are not paired.** Any permitted user on any enrolled device is accepted.
- **Revocation takes time.** Removing a device's SPIRE entry stops renewal; an SVID already issued lasts until it expires (an hour by default).
- **How strong the proof is depends on enrolment.** SPIRE's built-in node attestors include `tpm_devid` (key held in the TPM, needs a DevID certificate), `x509pop` (an existing device certificate, for example from MDM) and `join_token` (fine for a lab, weak for a fleet).

## Decisions needed

1. **Does TLS reach the gateway?** Mutual TLS needs a direct connection or TCP passthrough. Behind an ingress that ends TLS, which is how the VM Dashboard hosts it, the certificate never arrives. The alternative is a short-lived JWT-SVID in a second header, which works through any ingress but can be replayed until it expires. *Recommendation: mutual TLS first; add the header as an explicit opt-in if you need the hosted setup.*
2. **Which platform first?** *Recommendation: whichever one your demo laptop runs. SPIRE's device attestation on Windows needs checking before we commit to it.*
3. **How are devices enrolled?** *Recommendation: `join_token` for the lab, `x509pop` with MDM certificates for real use.*

## To prove early

- That a real MCP client accepts a plain `http://127.0.0.1` server that uses OAuth. The MCP specification does not address this.
- That the identity provider accepts the `resource` value the client sends, which would be the loopback URL. The specification requires clients to send one. If the provider refuses it, the device agent will have to do the sign-in itself.

These two can change the design, so the first step is a throwaway relay tested with your chatbot and identity provider, before any packaging.
