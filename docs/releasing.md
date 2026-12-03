# Releases

Every release is built by the `release` workflow from a version tag and publishes four things, all signed with [Sigstore cosign](https://docs.sigstore.dev/) keyless signing (no signing key to store or leak; the signature binds to this repository's workflow identity):

| Artifact | Where |
|---|---|
| Binaries for Linux, macOS and Windows (amd64, arm64) plus `SHA256SUMS` and its signature | GitHub release |
| Container image (multi-arch, with SBOM and build provenance) | `ghcr.io/weaverlab-xyz/credential-gateway:<version>` |
| Helm chart (version and appVersion equal the release) | `oci://ghcr.io/weaverlab-xyz/charts/credential-gateway` |

## Install a release

The examples use `26.0.0`; substitute the version you want. The chart in a checkout reads `0.1.0` as a placeholder: the release workflow stamps the real version when it packages the chart.

```powershell
helm install gateway oci://ghcr.io/weaverlab-xyz/charts/credential-gateway --version 26.0.0 -n credential-gateway --create-namespace -f values.yaml
```

The chart pulls the image of the same version. See [kubernetes.md](kubernetes.md) for the values.

## Verify what you downloaded

Binaries: check the checksum, then the signature on the checksum file.

```powershell
cosign verify-blob SHA256SUMS --bundle SHA256SUMS.sigstore.json `
  --certificate-identity-regexp "^https://github.com/Weaverlab-xyz/Credential-Gateway/.github/workflows/release.yml@refs/tags/v" `
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

Image and chart:

```powershell
cosign verify ghcr.io/weaverlab-xyz/credential-gateway:26.0.0 `
  --certificate-identity-regexp "^https://github.com/Weaverlab-xyz/Credential-Gateway/.github/workflows/release.yml@refs/tags/v" `
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

## Cut a release (maintainers)

1. Make sure `main` is green.
2. Tag and push: `git tag v26.0.0; git push origin v26.0.0`. Versions are calendar-based, `YY.MINOR.PATCH`: the first number is the year, the second counts feature releases within the year (starting at 0), the third counts fixes to one of them. They are still valid semantic versions, so Helm and image tooling accept them.
3. The workflow builds, signs and publishes, then creates the GitHub release with generated notes.

To rehearse without publishing, run the `release` workflow by hand on a branch (Actions tab → release → Run workflow): it builds everything and uploads the results as workflow artifacts, but pushes and signs nothing.

While the repository is private, the packages are private too and need `docker login ghcr.io` / `helm registry login ghcr.io` with a token that can read packages. Make the packages public (Package settings → Change visibility) when the repository goes public.
