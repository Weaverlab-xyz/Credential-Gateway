<!-- Generated from entries/ansible-cyberark-pas.yaml by `go run ./tools/gen-integration-docs`. Do not edit by hand. -->

# Ansible (cyberark.pas.cyberark_credential)

> Fetch credentials in Ansible playbooks from the gateway through the CCP-compatible API.

| | |
|---|---|
| Vendor | Ansible |
| Category | Automation |
| How it works | CCP-compatible API |
| Vendor documentation | <https://docs.ansible.com/ansible/latest/collections/cyberark/pas/index.html> |
| Status | Written from the tool's public documentation; not yet run against the gateway. |

## What it does

The `cyberark.pas.cyberark_credential` Ansible module retrieves a credential from a CCP-style endpoint by Application ID.
Point it at the gateway and the playbook gets the credential from whichever Safe you mapped, with no secret in the playbook.

## What the secret must contain

Whatever the CCP account maps to: for a managed account or credential secret the module receives the password in Content.

Fields used: `password`.

## Set it up

1. **Install the collection.** It is no longer bundled with Ansible 15, so install it yourself on the controller:

       ansible-galaxy collection install cyberark.pas

2. **In the gateway console**, open *Callers & CCP*:
   - add a **caller** for the Ansible controller: its network range, and an AppID such as `ansible`. (If you enabled mutual TLS on the CCP endpoint, you can match on the client certificate's name instead and use the module's `client_cert` / `client_key`.)
   - add a **CCP account**: Safe `Prod`, Object `db-reader`, mapped to a Safe and secret, with that caller ticked.
3. **Use it in a playbook** (below). The module's `query` can use `Safe`, `Folder`, `Object`, `UserName`, `Address`, `Database` and `PolicyID`; any other field is refused with `400` rather than ignored.
4. Keep the credential out of logs with `no_log: true`.

## Examples

**Playbook task**

```yaml
- name: Get the database credential from the gateway
  cyberark.pas.cyberark_credential:
    api_base_url: "https://gateway.example.com:8443"
    app_id: "ansible"
    query: "Safe=Prod;Object=db-reader"
    validate_certs: true
  register: cred
  no_log: true

- name: Use it
  ansible.builtin.debug:
    msg: "connected as {{ cred.result.UserName }}"
  no_log: true
```

## Notes

- Written from the module's public documentation; not yet run against the gateway. The names under `cred.result` follow the module's Return Values, so check them against the collection's documentation for your version.
- `validate_certs: true` needs the gateway's certificate to be trusted by the controller. For a lab with the self-signed certificate from `ccgateway init`, either trust it or set `validate_certs: false` (never in production).
- Collection documentation: https://docs.ansible.com/ansible/latest/collections/cyberark/pas/index.html and https://github.com/cyberark/ansible-security-automation-collection

---
[All integrations](../README.md) | [Admin guide](https://github.com/Weaverlab-xyz/Credential-Gateway/blob/main/docs/admin-guide.md) | [Getting started](https://github.com/Weaverlab-xyz/Credential-Gateway/blob/main/docs/getting-started.md)
