# Design: a device agent for MCP clients

**Status: prototype.** The gateway side works. `cmd/ccgateway-agent` is a prototype, tested against simulated services only and not part of a release. To try it on Windows with Claude and Entra ID, see [the trial guide](device-agent-windows-trial.md).

## Goal

When a chatbot on someone's computer makes an MCP call, the gateway should serve it only if **both** are proven:

- **the person**, by an OIDC access token, and
- **the device**, by an X.509-SVID that SPIRE issued to that computer ([spiffe.md](../spiffe.md)).

A stolen user token is then useless on another computer, and an enrolled computer is useless without a signed-in user.

## How it works

```
 the user's computer
 +-------------------------------------------------+
 | chatbot --stdio--> device agent                 |  mutual TLS (device SVID)
 |                     |  ^      ^                 |  Authorization: <user's token>
 |          signs in   |  |      +-- SVID -- SPIRE |-------------------> gateway --> MCP server
 |          (browser)  v  |                  agent |                       (Safe's token)
 +------------------ OIDC provider ----------------+
```

1. The chatbot starts the device agent as a **local MCP server** and talks to it over stdio. There is no listening port for other programs or web pages to use.
2. The device agent gets the device's SVID from the local SPIRE agent and signs the user in with their browser (authorization code with PKCE). The SVID's key and the tokens are kept in memory only.
3. It relays each MCP message to the gateway's reverse listener over mutual TLS.
4. The gateway checks both, then swaps in the MCP server's token from the Safe.

The device agent decides nothing. A tampered one can only fail to prove the device or the user.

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

## Why the device agent signs in, and why stdio

The first idea was a loopback web address that passed on the token the chatbot had obtained. It does not work with Claude and Entra ID:

- MCP clients must send the server's address as the OAuth `resource`. Entra ID requires that to agree with the requested scope, and answers `AADSTS9010010` when it does not. Claude Code users report this against Entra-protected servers ([#52871](https://github.com/anthropics/claude-code/issues/52871), [#76096](https://github.com/anthropics/claude-code/issues/76096)). The device agent asks for the scope and sends no `resource`.
- Once the device agent holds the user's sign-in, an open port would lend it to every program on the computer. Stdio has no port.

## Built

- Gateway: a caller needs both proofs, and access ends when the first of them expires.
- Gateway: the audit actor has the user in `subject` and the device in `spiffe_id`.
- Gateway: a user with a good token on an unproven device gets `403`, not a `401` that would send them to sign in again. The audit log says why.
- Device agent: stdio to streamable HTTP, sign-in and refresh, SVID renewal without dropping calls, the gateway verified by CA or SPIFFE ID, and a `-check` option.

## Not built

1. **A way through an ingress that ends TLS.** The VM Dashboard hosts the gateway behind one, so the device's certificate never arrives. The plan is an opt-in second header with a short-lived JWT-SVID. It can be replayed until it expires, which mutual TLS does not allow.
2. **Remembering the sign-in.** Each start of the device agent signs in again. On Windows the refresh token could be kept with DPAPI.
3. Installer, signed release builds, user documentation.

## Limits

- **Only MCP servers that run on the computer are covered.** Claude's custom connectors are called from Anthropic's cloud, [in Claude Desktop too](https://support.claude.com/en/articles/11175166-get-started-with-custom-connectors-using-remote-mcp), so they never pass through the device. Use the local MCP server configuration of Claude Desktop or Claude Code.
- **It proves enrolment, not health.** An SVID says "this is a computer we enrolled". It says nothing about patching, disk encryption or malware. Posture would have to control whether the SVID is issued or renewed.
- **Malware running as the user can get both proofs.**
- **Device and user are not paired.** Any permitted user on any enrolled device is accepted.
- **Revocation takes time.** Removing a device's SPIRE entry stops renewal; an SVID already issued lasts until it expires (an hour by default).
- **How strong the proof is depends on enrolment.** SPIRE's `join_token` is fine for a lab and weak for a fleet. `x509pop` uses an existing device certificate, but reads its key from a file, not from the Windows certificate store. `tpm_devid` keeps the key in the TPM and needs a DevID certificate; its source has Windows support, which we have not tried.
