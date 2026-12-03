# Getting started

This walks you from nothing to an application receiving a credential through the gateway. It takes about five minutes plus
whatever time your Safe's setup needs. The console has the same checklist built in (**Get started** tab), so you can follow along there.

**What you will have at the end:** a running gateway, one Safe connected, one application (or CCP account) using it, and a request
you ran yourself that succeeded and shows up in the audit log.

## 0. What you need

- The `ccgateway` binary for your OS (or build it: `go build -o ccgateway ./cmd/ccgateway`, Go 1.27+).
- A Safe to read from, and the details to connect to it (see step 4).
- A destination to call (a REST API that takes a token or basic auth) or an application that already speaks the CCP API.

## 1. Create your setup folder

```powershell
.\ccgateway.exe init
```

On Linux/macOS use `./ccgateway init`. This creates `./ccgateway-config` containing:

| File | What it is |
|---|---|
| `config.yaml` | Settings. The console edits the Safes, connectors and callers for you, and keeps your comments. |
| `admin.token` | The console password. Keep it private. |
| `certs/server.crt`, `server.key` | A self-signed TLS certificate for localhost, so the console and CCP endpoint use HTTPS from the start. |
| `connectors/` | One small YAML file per application you connect (managed by the console). |

Options: `-dir` (folder), `-admin-port` (default 9443), `-proxy-port` (3128), `-ccp-port` (8443; `0` turns a listener off), `-hostnames` (extra
names for the certificate, if other machines will connect), `-listen` (address to bind; default `127.0.0.1`, so nothing is reachable from
the network until you decide). Running `init` again never overwrites your token or certificate.

## 2. Start it

```powershell
.\ccgateway.exe -config .\ccgateway-config\config.yaml
```

You should see lines saying the console, proxy and CCP endpoint are listening. Leave it running. (To run it as a service that starts
at boot, see [deployment.md](deployment.md); do that after you have it working.)

## 3. Open the console

Browse to **https://localhost:9443** and accept the warning for the self-signed certificate (for production, use a certificate from
your own CA). Sign in with the contents of `admin.token`:

```powershell
Get-Content .\ccgateway-config\admin.token      # Linux/macOS: cat ./ccgateway-config/admin.token
```

You land on **Get started**. It shows four steps and ticks them off as you go.

## 4. Connect a Safe

Open **Safes** and add one. You never type a secret: for each credential you give the **name of an environment variable** or the **path of a
file** that holds it. Set that variable (or create that file) in the environment the gateway runs in, then click **Test connection**.

**Workload Credentials** (best for non-human credentials)

- Site ID, from Pathfinder.
- A token file. Preferred: the short-lived workload-identity token your platform writes (audience = your site ID), which needs no secret to be
  provisioned. Fallback: a Pathfinder Personal Access Token saved in a file.

**Password Safe** (managed accounts)

- Server URL, for example `https://passwordsafe.example.com`.
- An **API Key Policy** registration (BeyondInsight: *Configuration, General, API Registrations*) with an authentication rule for the gateway's IP.
  Give the gateway the registration's key (as a variable or file), the RunAs user, and the PAT too if the registration requires one.
- Or an **API Access Policy** registration for OAuth: client ID plus client secret (as a variable or file). A PAT is not used with OAuth.

**Secrets Safe**: same server and registration as Password Safe; the RunAs user needs read access to the folders you will use.

If **Test connection** fails, the message says why; see the table at the end.

## 5. Decide who may use the gateway

Open **Callers & CCP** and add a caller: an application or machine, matched by source network range, client certificate, a shared token, an identity token (Kubernetes, cloud, CI) and/or AppID.
Every identifier you set must match, and an AppID alone is only a label, so pair it with something stronger. For a first try a network range is enough; for anything real, see
[caller-identity.md](caller-identity.md) for what to choose on premises, in cloud VMs, in Kubernetes and in cloud containers.

To try things from the same computer, click **Add test caller for this computer** on the Get started tab. It creates a caller that matches only `127.0.0.1`.

## 6. Connect an application

**Through the proxy** (any application that can use an HTTP proxy): the easiest way is **Integrations**. Find your tool (GitHub, Slack, Jira, OpenAI and more, or a generic template), click **Use this integration**, and the connector form opens pre-filled; you only choose the Safe and the secret (steps 2 and 4 below). To build one from scratch, open **Connectors, New connector**.

1. **Destination host**, for example `api.example.com`, and optionally a path prefix such as `/v1`.
2. **Safe** and the **secret** to use (path, or system and account, or folder and title).
   Click **Test secret reference**: it confirms the secret exists and lists its *field names*, never values.
3. **How to inject**: Basic, Bearer, a custom header, a query parameter, a template.
4. **Allowed callers**: tick who may use it. If none is ticked, nobody can.

**Through the CCP-compatible API** (applications that already call a CCP-style endpoint): open **Callers & CCP, Add CCP account** and map a Safe/Object name
to a secret. The application only changes its base URL.

## 7. Try it

The **Get started** tab prints a ready-to-copy command built from your own connector, for example:

```powershell
curl.exe -x http://localhost:3128 http://api.example.com/v1/things
```

or, for a CCP account:

```powershell
curl.exe -k "https://localhost:8443/AIMWebService/api/Accounts?AppID=billing&Safe=Prod&Object=db-reader"
```

(`-k` skips certificate checking for the self-signed test certificate.) The response comes back and the **Audit** tab shows the request, who made it, which
Safe it came from, and the outcome, never the secret. The fourth step on the checklist turns green after the first success.

## 8. What next

- Run it as a service: [deployment.md](deployment.md).
- Replace the self-signed certificate with one from your CA, and keep the console on an admin-only network.
- Sign admins in with single sign-on instead of the token: [admin-guide.md](admin-guide.md).
- For applications that can only use an HTTPS proxy setting, enable HTTPS interception: [admin-guide.md](admin-guide.md).
- Check the audit log's integrity on a schedule: `ccgateway -verify-audit path/to/audit.jsonl`.

## When something is off

| You see | Likely cause and fix |
|---|---|
| Browser warns about the certificate | Expected with the generated self-signed certificate. Use your own CA's certificate for real use. |
| Can't sign in | Use the exact contents of `admin.token`. After 5 wrong tries from one address you are locked out for a minute. |
| **Test connection** says authentication failed | Wrong or expired credential; the gateway's IP is not allowed on the API registration; for Password Safe, a PAT is required but not supplied. |
| **Test connection**: "env var ... is empty" | The variable is not set in the gateway's own environment (a service needs a restart to see new variables). Or use a file instead. |
| **Test connection**: certificate error | The Safe uses a private CA. Set **CA bundle file** on the Safe. |
| `403` when you try it | No connector or account matches, or the caller is not allowed. The two look identical on purpose. Check that a caller matches your address and is ticked on the connector, and read the **Audit** entry. |
| `502 credential unavailable` | The Safe refused or was unreachable. Use **Test secret reference** on the connector and read the **Audit** detail. |
| `connection refused` on the proxy or CCP port | That listener is off or bound to another address. Check `proxy:` / `ccp:` in `config.yaml` (`init` binds to `127.0.0.1`). Changing listeners needs a restart. |
| Saving is refused | The message names the problem (unknown Safe or caller, a literal secret, a bad name). Nothing is changed when a save is refused. |

**Check a setup without starting it.** `ccgateway check -config config.yaml` loads the configuration and connector files, confirms the callers, Safes and cache settings are consistent, and calls each Safe's authentication check. It reads no secret and writes nothing, and exits 1 if anything fails, so it also fits a deployment pipeline. Add `-offline` to check the files only.

More: [admin-guide.md](admin-guide.md) (everything the console does) and [deployment.md](deployment.md) (services and containers).
