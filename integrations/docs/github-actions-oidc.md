<!-- Generated from entries/github-actions-oidc.yaml by `go run ./tools/gen-integration-docs`. Do not edit by hand. -->

# GitHub Actions (OIDC identity token)

> A workflow job proves who it is with GitHub's OIDC token and fetches a credential, with no stored secret.

| | |
|---|---|
| Vendor | GitHub |
| Category | Automation |
| How it works | CCP-compatible API |
| Vendor documentation | <https://docs.github.com/en/actions/security-for-github-actions/security-hardening-your-deployments/about-security-hardening-with-openid-connect> |
| Status | Written from the tool's public documentation; not yet run against the gateway. |

## What it does

GitHub Actions can issue each job a short-lived signed token that names the repository, branch and workflow. The gateway can verify
that token and let only the right jobs fetch a credential, so no long-lived secret is stored in GitHub.

## What the secret must contain

Whatever the CCP account maps to.

Fields used: `password`.

## Set it up

1. **In the gateway**, add a **caller** that accepts GitHub's tokens, limited to your repository and branch:

       callers:
         - name: deploy-job
           jwt:
             issuer: https://token.actions.githubusercontent.com
             audience: ccgateway
             subject: ["repo:your-org/your-repo:ref:refs/heads/main"]
           audit_claims: [repository, workflow, run_id]

   Use `subject_prefix` or `claims` for more than one branch. Never accept the issuer without a subject or claim rule: every GitHub repository could then fetch the credential.
2. Add a **CCP account** for the credential and tick that caller.
3. **In the workflow**, give the job `permissions: id-token: write`, request a token for the audience `ccgateway`, and send it to the gateway (below).
4. The gateway's CCP endpoint must be reachable from the runner. GitHub-hosted runners come from the public internet; for a private gateway use a self-hosted runner on your network.

## Examples

**Workflow step**

```yaml
permissions:
  id-token: write
  contents: read
steps:
  - name: Fetch the credential
    run: |
      TOKEN=$(curl -sH "Authorization: bearer $ACTIONS_ID_TOKEN_REQUEST_TOKEN" \
        "$ACTIONS_ID_TOKEN_REQUEST_URL&audience=ccgateway" | jq -r .value)
      PASSWORD=$(curl -s --cacert gateway-ca.pem -H "Authorization: Bearer $TOKEN" \
        "https://gateway.example.com:8443/AIMWebService/api/Accounts?AppID=ci&Safe=Prod&Object=deploy-key&Reason=$GITHUB_RUN_ID" | jq -r .Content)
      echo "::add-mask::$PASSWORD"
```

## Notes

- Written from GitHub's public documentation; not yet run against the gateway. Check the token's claim names (`sub`, `repository`, `workflow`, `run_id`) against GitHub's documentation for your setup.
- Mask the value (`::add-mask::`) before anything can print it.

---
[All integrations](../README.md) | [Admin guide](https://github.com/Weaverlab-xyz/Credential-Gateway/blob/main/docs/admin-guide.md) | [Getting started](https://github.com/Weaverlab-xyz/Credential-Gateway/blob/main/docs/getting-started.md)
