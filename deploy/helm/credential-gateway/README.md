# credential-gateway Helm chart

Runs the Credential Gateway as a resilient, scalable Kubernetes service. Full guide: [docs/kubernetes.md](../../../docs/kubernetes.md).

```powershell
helm install gateway . -n credential-gateway --create-namespace -f my-values.yaml
helm test gateway -n credential-gateway
```

Every setting is documented in [values.yaml](values.yaml) and type-checked by `values.schema.json`. Notable rules:

- Credentials are never values. Use `*_file` references from `secretMounts` or `workloadIdentity`.
- The CCP endpoint and console need TLS (`gateway.tls.existingSecret`) unless `gateway.insecureHTTP` is set for a lab.
- `terminationGracePeriodSeconds` must be at least `gateway.shutdownDelay` + 15s.
- The console is read-only; change configuration through values (GitOps).

Fixtures in `ci/` exercise every template; `e2e/` drives the kind cluster test.
