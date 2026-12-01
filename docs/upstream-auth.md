# Authenticating to destinations

Most APIs take a credential in a header, and the first five inject types (`basic`, `bearer`, `header`, `query`, `template`) cover those. Two more cover APIs that do not take a stored secret as is.

## OAuth 2.0 client credentials

For an API that wants a short-lived access token obtained with a client id and secret. Keep the **client id and secret** in a Safe; the gateway exchanges them, caches the token until just before it expires, and sends it as a Bearer token. The application never sees the client secret or the exchange.

```yaml
name: partner-api
match: {host: api.partner.example}
provider: wlc
ref: {path: prod/partner/oauth-client}     # a secret with client_id and client_secret
inject:
  type: oauth2_client_credentials
  token_url: https://login.partner.example/oauth/token
  scope: "read write"                      # optional
  audience: https://api.partner.example    # optional, sent as an "audience" parameter
callers: [apps]
```

| Field | Meaning |
|---|---|
| `token_url` | Required, must be https. Where the client credentials are exchanged. |
| `scope`, `audience` | Optional parameters of the exchange. |
| `auth_style` | `basic` (default, HTTP Basic as RFC 6749 describes) or `body` (id and secret in the form) for servers that insist. |
| `client_id_field`, `client_secret_field` | Which secret fields hold them. Defaults: `client_id` then `username`; `client_secret` then `password`. |

Behavior:

- One exchange serves every request until the token is within 30 seconds of expiring (the server's `expires_in`; five minutes if it does not say). Concurrent requests share one exchange.
- A rotated client secret is not matched to the old token: a new secret gets a new exchange.
- Tokens are held in memory only.
- The exchange goes out under the same address rules as the request (see [routing-and-safety.md](routing-and-safety.md)) and never follows a redirect. A failed exchange gives the caller `502` and the audit log the status and the standard OAuth error code (such as `invalid_client`), never the response body.
- Only Bearer tokens are supported.

## AWS Signature Version 4

For AWS APIs and anything that accepts SigV4 (API Gateway with IAM auth, S3, STS, and others). The secret holds an **access key id**, a **secret access key** and optionally a **session token**; the gateway signs each request.

```yaml
name: aws-orders-api
match: {host: abc123.execute-api.eu-west-1.amazonaws.com}
provider: wlc
ref: {kind: dynamic, name: aws-orders-role}   # or a static secret
inject:
  type: aws_sigv4
  region: eu-west-1
  service: execute-api
callers: [apps]
```

| Field | Meaning |
|---|---|
| `region`, `service` | Required: the region and service name in the credential scope. |
| `access_key_field`, `secret_key_field`, `session_token_field` | Which secret fields to use. Defaults: `access_key_id` (also `accessKeyId`, then `username`), `secret_access_key` (also `secretAccessKey`, then `password`), `session_token` (also `sessionToken`). |
| `unsigned_payload` | Sign `UNSIGNED-PAYLOAD` instead of hashing the body (S3 over https only). |

Behavior:

- The signed headers are `host`, `x-amz-date`, every other `x-amz-*` header, `content-type` and `content-md5` when present. An `Authorization` header or `x-amz-*` credential headers sent by the application are discarded.
- **The request body is read into memory to hash it.** The limit is the connector's `limits.max_request_bytes`, or 16 MiB if none is set; a larger body is refused. For large S3 uploads use `unsigned_payload`.
- For S3 the `x-amz-content-sha256` header is added.
- With the dynamic secrets of Workload Credentials (an assumed role), the temporary key, secret and session token are used and renewed by the same caching and lease handling as any dynamic secret.

The signing follows the AWS documentation, and the tests check it against AWS's published example signatures.

## Not covered

These common schemes are not built: HMAC request signing other than AWS, a client certificate presented to the destination (mutual TLS to the upstream), and OAuth flows that need a user (authorization code, device code). Tell us which you need.
