<!-- Generated from entries/jenkins-pipeline-ccp.yaml by `go run ./tools/gen-integration-docs`. Do not edit by hand. -->

# Jenkins pipeline (fetch a credential at run time)

> Fetch a credential inside a Jenkins pipeline step from the gateway's CCP-compatible API.

| | |
|---|---|
| Vendor | Jenkins |
| Category | Automation |
| How it works | CCP-compatible API |
| Vendor documentation | <https://www.jenkins.io/doc/book/pipeline/> |
| Status | Written from the tool's public documentation; not yet run against the gateway. |

## What it does

A pipeline step can call the gateway's CCP-compatible endpoint with `curl` and use the credential for the rest of that
step, so the secret is never stored in Jenkins. This is a plain HTTP pattern, not a Jenkins plugin.

## What the secret must contain

Whatever the CCP account maps to; the pipeline reads Content from the JSON response.

Fields used: `password`.

## Set it up

1. In the gateway console open *Callers & CCP* and add a **caller** for the Jenkins agents: their network range (use the agents' addresses, not the controller's, if agents make the call).
2. Add a **CCP account** mapping Safe/Object (for example `CI` / `deploy-key`) to a Safe and secret, with that caller ticked.
3. Make the gateway's CA trusted by the agents (or pass `--cacert`).
4. Use the step below. It needs `curl` and `jq` on the agent.

## Examples

**Declarative pipeline step (Linux agent)**

```groovy
stage('Deploy') {
  steps {
    sh '''
      set +x   # never echo the credential
      PASSWORD=$(curl -fsS --cacert /etc/ssl/gateway-ca.pem \
        "https://gateway.example.com:8443/AIMWebService/api/Accounts?AppID=jenkins&Safe=CI&Object=deploy-key" \
        | jq -r .Content)
      ./deploy.sh --password "$PASSWORD"
    '''
  }
}
```

## Notes

- Written as a generic pattern, not run against a Jenkins instance. Adapt the step to your agent OS (use `Invoke-RestMethod` on Windows agents).
- The credential only exists in that step's environment. Do not write it to the workspace or echo it; avoid `set -x` and shell tracing.

---
[All integrations](../README.md) | [Admin guide](https://github.com/Weaverlab-xyz/Credential-Gateway/blob/main/docs/admin-guide.md) | [Getting started](https://github.com/Weaverlab-xyz/Credential-Gateway/blob/main/docs/getting-started.md)
