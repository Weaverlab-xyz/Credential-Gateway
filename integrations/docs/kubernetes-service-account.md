<!-- Generated from entries/kubernetes-service-account.yaml by `go run ./tools/gen-integration-docs`. Do not edit by hand. -->

# Kubernetes pod (service-account token)

> A pod proves who it is with a projected service-account token, with no stored secret, and fetches a credential.

| | |
|---|---|
| Vendor | Kubernetes |
| Category | Automation |
| How it works | CCP-compatible API |
| Vendor documentation | <https://kubernetes.io/docs/concepts/storage/projected-volumes/#serviceaccounttoken> |
| Status | Written from the tool's public documentation; not yet run against the gateway. |

## What it does

Kubernetes can give each pod a short-lived signed token for its service account, for an audience you choose. The gateway verifies
it against the cluster's OpenID Connect issuer and matches the namespace and service account, so the right workloads (and only
those) get the credential, in cloud clusters and on premises.

## What the secret must contain

Whatever the CCP account maps to.

Fields used: `password`.

## Set it up

1. **Find the cluster's issuer URL** (your cloud's cluster details, or `kubectl get --raw /.well-known/openid-configuration`). The gateway must be able to reach `<issuer>/.well-known/openid-configuration` and the key set it points to. If it cannot (a private cluster), export the keys with `kubectl get --raw /openid/v1/jwks`, mount the file for the gateway and use `jwks_file`.
2. **In the gateway**, add a **caller**:

       callers:
         - name: billing-pods
           jwt:
             issuer: https://oidc.example-cluster.example/id/ABC123
             audience: ccgateway
             subject_prefix: ["system:serviceaccount:billing:"]

   (The subject of a service-account token is `system:serviceaccount:<namespace>:<name>`.)
3. **In the pod**, project a token for that audience and send it as `Authorization: Bearer`.

## Examples

**Pod spec**

```yaml
spec:
  serviceAccountName: api
  containers:
    - name: app
      volumeMounts:
        - {name: gw-token, mountPath: /var/run/secrets/gateway, readOnly: true}
  volumes:
    - name: gw-token
      projected:
        sources:
          - serviceAccountToken: {audience: ccgateway, expirationSeconds: 600, path: token}
```

**Request**

```bash
curl --cacert gateway-ca.pem \
  -H "Authorization: Bearer $(cat /var/run/secrets/gateway/token)" \
  "https://gateway.example.com:8443/AIMWebService/api/Accounts?AppID=billing&Safe=Prod&Object=db-reader"
```

## Notes

- Written from Kubernetes' public documentation; not yet run against the gateway or a real cluster issuer. Cloud clusters publish their issuer differently: check your provider's documentation.
- Also add a Kubernetes NetworkPolicy so only the pods that need the gateway can reach it.

---
[All integrations](../README.md) | [Admin guide](https://github.com/Weaverlab-xyz/Credential-Gateway/blob/main/docs/admin-guide.md) | [Getting started](https://github.com/Weaverlab-xyz/Credential-Gateway/blob/main/docs/getting-started.md)
