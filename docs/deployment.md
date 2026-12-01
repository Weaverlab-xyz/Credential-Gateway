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

The image runs as a non-root user. Mount the config folder at `/etc/ccgateway` (the entrypoint is
`ccgateway -config /etc/ccgateway/config.yaml`) and secrets as files under `/run/secrets`, referenced by `*_file` options.
The console is the easiest way to configure a container: bind it to `127.0.0.1` and reach it with an SSH tunnel or `kubectl port-forward`.

In **Kubernetes**, use a Secret mounted as files (or a projected service-account token for Workload Credentials workload
identity), a ConfigMap or PVC for `/etc/ccgateway`, and a `/healthz` readiness probe on the CCP port.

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
