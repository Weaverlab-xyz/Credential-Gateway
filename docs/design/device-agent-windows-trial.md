# Trying the device agent on Windows with Claude and Entra ID

This tests the [device agent](device-agent.md) prototype with a **standalone** gateway. It does not work through the VM Dashboard's hosted gateway yet, because the ingress there ends TLS.

**None of this has been run on Windows or against Entra ID.** The agent has worked with a real SPIRE server on Linux and a stand-in identity provider. Names in `<angle brackets>` are yours to fill in.

## 1. Entra ID

Two app registrations:

| | Gateway (the API) | Device agent (the client) |
|---|---|---|
| Purpose | what the token is for | what signs the user in |
| Expose an API | ID URI `api://<gateway-app-id>`, scope `mcp.access` | |
| Manifest | `requestedAccessTokenVersion`: `2` | |
| Authentication | | Mobile and desktop applications, redirect URI `http://localhost` |
| API permissions | | delegated: the gateway's `mcp.access` |

The device agent is a public client, so do not create a secret. To limit who may use it, turn on *Assignment required* on the gateway's enterprise application and assign people or groups.

## 2. SPIRE

You need a SPIRE server that the PC can reach (port 8081 by default). On the server:

```bash
# 1. a one-time token to enrol the PC
spire-server token generate -spiffeID spiffe://<trust-domain>/pc/<pc-name>

# 2. what the PC's device agent will be called, and which Windows user may use it
spire-server entry create \
  -parentID spiffe://<trust-domain>/pc/<pc-name> \
  -spiffeID spiffe://<trust-domain>/device/<pc-name> \
  -selector 'windows:user_name:<DOMAIN-or-PC>\<user>'

# 3. files to copy: one for the gateway, one for the PC
spire-server bundle show -format spiffe > bundle.json
spire-server bundle show > bootstrap.crt
```

On the PC, download `spire-<version>-windows-amd64.zip` from the [SPIRE releases](https://github.com/spiffe/spire/releases) and check it against its `sha256sum` file. Save this as `agent.conf`:

```hcl
agent {
  data_dir          = "C:\\spire\\data"
  server_address    = "<spire-server>"
  server_port       = "8081"
  trust_domain      = "<trust-domain>"
  trust_bundle_path = "C:\\spire\\bootstrap.crt"
}
plugins {
  NodeAttestor "join_token" { plugin_data {} }
  KeyManager "disk" { plugin_data { directory = "C:\\spire\\data" } }
  WorkloadAttestor "windows" { plugin_data {} }
}
```

Start it from an elevated PowerShell window (the token is only needed the first time):

```powershell
C:\spire\bin\spire-agent.exe run -config C:\spire\agent.conf -joinToken <token>
```

In a normal window, as the user, confirm that the PC gets its identity:

```powershell
C:\spire\bin\spire-agent.exe api fetch x509
```

## 3. Gateway

Build it from this branch: the `403` for an unproven device and `spiffe_id` in the audit log are not in a release yet. It can run on the PC or elsewhere, as long as nothing in between ends TLS. Add to `config.yaml`:

```yaml
reverse:
  listen: ":8444"
  tls_cert: ./certs/server.crt
  tls_key: ./certs/server.key
spiffe:
  trust_domains:
    - {name: <trust-domain>, bundle_file: ./bundle.json}
callers:
  - name: staff-on-managed-device
    spiffe: {id_prefix: ["spiffe://<trust-domain>/device/"]}
    jwt:
      issuer: https://login.microsoftonline.com/<tenant-id>/v2.0
      audience: <gateway-app-id>
      claims: {tid: <tenant-id>, scp: mcp.access}
```

On the connector for your MCP server, expose a path and allow only this caller:

```yaml
callers: [staff-on-managed-device]
reverse: {enabled: true, path: /pathfinder, upstream_path: /mcp}
```

`bundle.json` is a copy. When SPIRE rotates its keys, replace it (the gateway picks the change up), or use `bundle_endpoint` instead.

## 4. Device agent

```powershell
go build -o C:\ccgateway\ccgateway-agent.exe ./cmd/ccgateway-agent

$agentArgs = @(
    '-url',       'https://<gateway>:8444/pathfinder'
    '-issuer',    'https://login.microsoftonline.com/<tenant-id>/v2.0'
    '-client-id', '<device-agent-app-id>'
    '-scope',     'api://<gateway-app-id>/mcp.access'
    '-ca-file',   'C:\ccgateway\gateway-ca.pem'   # leave out if the gateway's certificate is publicly trusted
)
& C:\ccgateway\ccgateway-agent.exe @agentArgs -check
```

`-check` proves the device, signs you in, tries both against the gateway and says which part failed. It prints the token's claims to compare with the caller, never the token.

| Message | Look at |
|---|---|
| `no SVID arrived` | the SPIRE agent is not running, or the entry's `windows:user_name` does not match (`whoami` shows yours) |
| `the identity provider refused: ... AADSTS...` | the app registrations in step 1 |
| `the gateway did not accept your sign-in` or `refused the call` | compare the printed `iss`, `aud`, `tid`, `scp` with the caller; `ver=1.0` means the manifest setting in step 1 is missing. The gateway's audit log has the exact reason |
| `the gateway could not be reached` | address, port, or the gateway's certificate |

## 5. Claude

Continue in the same PowerShell window. For **Claude Code**, this writes the project's `.mcp.json`:

```powershell
if (Test-Path .mcp.json) { throw '.mcp.json already exists: add the server to it by hand' }
$json = @{ mcpServers = @{ pathfinder = @{
    command = 'C:\ccgateway\ccgateway-agent.exe'
    args    = $agentArgs
} } } | ConvertTo-Json -Depth 5
[IO.File]::WriteAllText("$PWD\.mcp.json", $json)   # UTF-8 without a byte order mark
$env:MCP_TIMEOUT = '120000'   # time to sign in while Claude Code waits for the server
claude
```

For **Claude Desktop**, put the same `pathfinder` entry under `mcpServers` in its local configuration (Settings, Developer, Edit Config) and restart it. Do not add it as a custom connector: those are called from Anthropic's cloud, not from the PC.

## 6. What to look for

1. Claude lists the MCP server's tools, and a tool call works.
2. The gateway's audit log shows you in `subject` and the PC in `spiffe_id`.
3. **Without the device:** delete the SPIRE entry, stop the SPIRE agent and run `-check` again. It fails at the first step.
4. **Without the user:** sign in as someone who is not assigned. Entra ID or the gateway refuses.
