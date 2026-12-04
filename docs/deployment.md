# Deployment guide

The gateway is one static binary. It runs the same on **Linux**, **Windows** and in a **container**; this guide covers installing
it as a proper service on each. For first-time setup of safes, connectors and callers, see the [admin guide](admin-guide.md).

| | Linux | Windows | Container |
|---|---|---|---|
| Runs as | systemd service (`deploy/systemd`) | Windows service (`ccgateway service`) | non-root distroless image |
| Logs | `journalctl -u ccgateway` | Windows Event Log (source `CredentialGateway`) | stdout/stderr |
| Reload config | `systemctl reload ccgateway` (SIGHUP) | console saves apply instantly; otherwise restart | console saves apply instantly; otherwise restart |
| Stop | `systemctl stop` (graceful) | `ccgateway service stop` (graceful) | SIGTERM (graceful) |
| Secrets files | `chmod 600`, owned by the service user | NTFS ACL for the service account | mounted secrets |

## How paths work (read this once)

**Relative paths in `config.yaml` are resolved against the folder that contains the config file**, not the working directory. So
`audit_file: ./audit.jsonl` always means "next to my config", whichever way the gateway is started (a service starts in
`C:\Windows\System32` or `/`, which would otherwise break everything). Absolute paths work everywhere too.

Changes to listeners, certificates and the proxy CA need a **restart**. Everything the console edits (safes, connectors, callers,
CCP accounts) applies **immediately**.

## Linux (systemd)

```bash
# 1. user, binary, folders
sudo useradd --system --home-dir /var/lib/ccgateway --shell /usr/sbin/nologin ccgateway
sudo install -m 0755 ccgateway /usr/local/bin/ccgateway
sudo install -d -o ccgateway -g ccgateway -m 0750 /etc/ccgateway /etc/ccgateway/connectors
# 2. a first config and an admin token for the console
#    (shortcut: `sudo -u ccgateway ccgateway init -dir /etc/ccgateway` creates config, token and a self-signed certificate)
sudo -u ccgateway cp config.example.yaml /etc/ccgateway/config.yaml
head -c 24 /dev/urandom | base64 | sudo -u ccgateway tee /etc/ccgateway/admin.token >/dev/null
sudo chmod 0600 /etc/ccgateway/admin.token
# 3. the service
sudo install -m 0644 deploy/systemd/ccgateway.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now ccgateway
systemctl status ccgateway
```

The unit file is sandboxed: no new privileges, read-only system, private `/tmp`, no devices, no capabilities, restricted network
families and system calls. Only `/etc/ccgateway` (so the console can save) and `/var/lib/ccgateway` are writable.

- **Ports below 1024** (for example 443): uncomment the `CAP_NET_BIND_SERVICE` lines in the unit.
- **Secrets**: keep them out of `config.yaml`. Either point a `*_file` option at a file readable only by `ccgateway`, or use systemd credentials:
  `LoadCredential=ps_api_key:/etc/ccgateway/secrets/ps_api_key` and `api_key_file: /run/credentials/ccgateway.service/ps_api_key`.
  At start the gateway **warns** about any secret file that other users can read (`chmod 600` it).
- **Reload** after editing `config.yaml` by hand: `sudo systemctl reload ccgateway`. A config with errors is rejected and the running
  configuration keeps serving (the error is in `journalctl`, and in the audit log as a `reload` event).
- **Logs**: `journalctl -u ccgateway -f`. The audit trail is `/var/lib/ccgateway/audit.jsonl` (set `audit_file` accordingly);
  verify it with `ccgateway -verify-audit /var/lib/ccgateway/audit.jsonl`.

## Windows (service)

Run PowerShell **as Administrator**.

```powershell
# 1. a folder for the binary, config, certificates and audit log
New-Item -ItemType Directory -Force C:\ProgramData\CredentialGateway\connectors | Out-Null
Copy-Item .\ccgateway.exe C:\ProgramData\CredentialGateway\
Copy-Item .\config.example.yaml C:\ProgramData\CredentialGateway\config.yaml   # then edit it

# 2. install and start (validates the config first; runs as the least-privilege LocalService account)
C:\ProgramData\CredentialGateway\ccgateway.exe service install -config C:\ProgramData\CredentialGateway\config.yaml -start

# 3. let that account use the folder (install prints this command for you)
icacls C:\ProgramData\CredentialGateway /grant "NT AUTHORITY\LocalService:(OI)(CI)M"
```

Other commands: `ccgateway service status | stop | start | uninstall`. Flags for `install`: `-name` (default `CredentialGateway`),
`-account` (default `NT AUTHORITY\LocalService`; use a dedicated account if you want one), `-start`.

`LocalService` is shared by other services on the machine, and any of them can read whatever you grant it (the admin token, certificates, secret files).
For a private identity, install with `-account virtual`: the service then runs as `NT SERVICE\CredentialGateway`, an account only it uses. That account
exists once the service is installed, so install first, grant it the folder, then start:

```powershell
C:\ProgramData\CredentialGateway\ccgateway.exe service install -config C:\ProgramData\CredentialGateway\config.yaml -account virtual
icacls C:\ProgramData\CredentialGateway /grant "NT SERVICE\CredentialGateway:(OI)(CI)M"
C:\ProgramData\CredentialGateway\ccgateway.exe service start
```

- **Logs** go to the Windows Event Log: *Event Viewer → Windows Logs → Application*, source `CredentialGateway`.
- The service starts automatically (delayed) and is **restarted after a failure** after 5s, 30s, then 2 minutes.
- **Secrets**: use `*_file` options pointing at files that only the service account (and Administrators) can read:
  ```powershell
  icacls C:\ProgramData\CredentialGateway\secrets /inheritance:r /grant "NT AUTHORITY\LocalService:(R)" /grant "BUILTIN\Administrators:(F)"
  ```
  (Machine-wide environment variables work too, but every administrator on the box can read them.)
- To change listeners or certificates: edit the config, then `ccgateway service stop` and `ccgateway service start`.
- Behind a corporate firewall: allow inbound on the CCP / proxy / console ports you enabled, and outbound HTTPS to your safes.

## Container

```bash
docker build -f deploy/Dockerfile -t ccgateway .
docker run -d --name ccgateway --restart unless-stopped \
  -p 127.0.0.1:9443:9443 -p 3128:3128 \
  -v ccgateway-config:/etc/ccgateway \
  -v /path/to/secrets:/run/secrets:ro \
  ccgateway
```

The image runs as a non-root user (uid 65532). Mount the config folder at `/etc/ccgateway` (the entrypoint is
`ccgateway -config /etc/ccgateway/config.yaml`) and secrets as files under `/run/secrets`, referenced by `*_file` options.

An empty config volume means the gateway cannot start. Create the first configuration once, **before** the `docker run` above. The volume must be
writable by the image's user, and the entrypoint has to be overridden because the image's own entrypoint is the server:

```bash
docker volume create ccgateway-config
docker run --rm -v ccgateway-config:/v busybox chown 65532:65532 /v
docker run --rm --entrypoint /ccgateway -v ccgateway-config:/etc/ccgateway \
  ghcr.io/weaverlab-xyz/credential-gateway:26.0.0 init -dir /etc/ccgateway -listen 0.0.0.0
docker run --rm -v ccgateway-config:/etc/ccgateway busybox cat /etc/ccgateway/admin.token   # the console password
```

`-listen 0.0.0.0` matters inside a container: `init` otherwise binds to `127.0.0.1`, which a published port cannot reach. Publish the console only on the
host's loopback, as in the example (`-p 127.0.0.1:9443:9443`). The `init` command uses the published image; if you built your own as `ccgateway`, use that name there instead.
The console is the easiest way to configure a container: bind it to `127.0.0.1` and reach it with an SSH tunnel or `kubectl port-forward`.

In **Kubernetes**, use a Secret mounted as files (or a projected service-account token for Workload Credentials workload
identity), a ConfigMap or PVC for `/etc/ccgateway`, and a `/healthz` readiness probe on the CCP port.

## Cloud container services (Azure Container Apps, ECS/Fargate, Cloud Run)

The image is an ordinary container, so it should run on a managed container service. **This is untested**: CI exercises plain Docker and
Kubernetes only, so treat a first deployment on one of these as a verification exercise. What to plan for:

- **Configuration.** The gateway needs a `config.yaml` at `/etc/ccgateway`. Provide it from a mounted volume, secret or config file, or build a small
  image on top of this one that contains it. The console saves edits back to that file, so on a service with no writable volume an edit is lost at the next
  restart. Manage the config as code and make the console a viewer:

  ```yaml
  admin:
    read_only: true        # the console refuses saves; use Copy YAML and change the source
  audit_file: stdout       # audit records on standard output for the platform's log collector
  ```

- **Several instances.** Replicas share nothing, so each keeps its own cache and rate budget. Set `fleet_size` to the *maximum* number of replicas
  you allow, so the fleet never exceeds a Safe's rate limit ([operations.md](operations.md)).
- **Who the callers are.** The best identity is the platform's own: the cloud service identity token of the calling workload, checked as an identity token
  ([caller-identity.md](caller-identity.md)). A shared token also works. If a load balancer sits in front, list it in `trusted_proxies` if you also match on network range.
- **Secrets.** Use the platform's secret store mounted as files and reference them with `*_file` options, as for Docker. Do not put values in environment variables
  visible to everyone who can read the service definition.
- **Ports.** The proxy (`3128`) is plain TCP carrying HTTP proxy requests, and HTTPS clients use `CONNECT`. The service must pass raw TCP through to the container
  (for example TCP ingress on Container Apps, or a network load balancer in front of Fargate). A service that only forwards HTTP requests, such as Cloud Run, is not a fit
  for the proxy; it can still serve the CCP endpoint (`8443`). The CCP listener needs a certificate and key mounted into the container, as in the Docker example.
- **Health.** Use `GET /healthz` (CCP port) for liveness and `GET /readyz` on the ops port (`8081`) for readiness. Allow time for graceful shutdown (`shutdown_delay`)
  when the platform replaces an instance.

These points follow from how the platforms document their networking; none has been run against the gateway.

## Health and monitoring

- `GET /healthz` on the **CCP listener** returns `200 ok` (use it for load balancer and readiness checks).
- Watch the log for lines beginning `ERROR`, `WARNING` and `AUDIT WRITE FAILED` (the Event Log maps these to Error and Warning).
- The audit log's hash chain detects tampering; run `-verify-audit` on a schedule and alert on failure.

## Upgrading

Stop the service, replace the binary, start it again. The config and audit log are compatible across versions; the audit chain
continues from the last record. `ccgateway version` prints the running build.

## Supported platforms

| Platform | Status |
|---|---|
| Linux amd64 / arm64 | supported, tested in CI (including as a systemd service) |
| Windows amd64 | supported, tested in CI (including as a Windows service) |
| Windows arm64 | builds in CI; not run in CI |
| macOS arm64 | builds in CI for development and labs; not a supported server platform |
