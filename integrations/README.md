<!-- Generated from entries/*.yaml by `go run ./tools/gen-integration-docs`. Do not edit by hand. -->

# Integrations

Ready-made integrations for the Credential Gateway: pick one, point it at a Safe, and applications get the credential without ever holding it.

**In the console:** open the **Integrations** tab, search or filter, and click **Use this integration**. It pre-fills the connector form; you choose the Safe and the secret.

There are two kinds:

- **Injecting proxy**: an HTTP API. The application calls it through the gateway's proxy and the gateway adds the credential. Nothing changes in the application except its proxy setting.
- **CCP-compatible API**: a tool that already fetches credentials from a CCP-style endpoint. It only changes its base URL.

46 integrations. Each page lists what the secret must contain, the connector, a test command, and exactly what the gateway sends.

## AI & LLM

| Integration | Vendor | How | Secret needs |
|---|---|---|---|
| [AI agent tool (Python or TypeScript): fetch a credential just in time](docs/agent-framework-tool.md) | Generic | CCP-compatible API | `password` |
| [Anthropic API](docs/anthropic.md) | Anthropic | Injecting proxy | `password` |
| [BeyondTrust Pathfinder MCP gateway (MCP access token)](docs/pathfinder-mcp-gateway.md) | BeyondTrust | Injecting proxy | `password` |
| [MCP gateway or MCP server (as a caller of the gateway)](docs/mcp-gateway-caller.md) | Generic | CCP-compatible API | `password` |
| [OpenAI API](docs/openai.md) | OpenAI | Injecting proxy | `password` |

## Automation

| Integration | Vendor | How | Secret needs |
|---|---|---|---|
| [Ansible (cyberark.pas.cyberark_credential)](docs/ansible-cyberark-pas.md) | Ansible | CCP-compatible API | `password` |
| [Any application using a CCP-style API](docs/generic-ccp-client.md) | Generic | CCP-compatible API | `password` |
| [Automation Anywhere Control Room](docs/automation-anywhere-control-room.md) | Automation Anywhere | CCP-compatible API | `username`, `password` |
| [BMC Control-M](docs/bmc-control-m.md) | BMC | CCP-compatible API | `username`, `password` |
| [Cloud VM or container (platform identity token)](docs/cloud-vm-identity-token.md) | Generic | CCP-compatible API | `password` |
| [GitHub Actions (OIDC identity token)](docs/github-actions-oidc.md) | GitHub | CCP-compatible API | `password` |
| [Itential Platform](docs/itential-platform.md) | Itential | CCP-compatible API | `password` |
| [Jenkins pipeline (fetch a credential at run time)](docs/jenkins-pipeline-ccp.md) | Jenkins | CCP-compatible API | `password` |
| [Kubernetes pod (service-account token)](docs/kubernetes-service-account.md) | Kubernetes | CCP-compatible API | `password` |
| [Microsoft Power Automate Desktop](docs/power-automate-desktop.md) | Microsoft | CCP-compatible API | `password` |
| [Rocket ASG-Zena](docs/rocket-asg-zena.md) | Rocket Software | CCP-compatible API | `password` |
| [UiPath Orchestrator](docs/uipath-orchestrator.md) | UiPath | CCP-compatible API | `username`, `password` |

## Collaboration

| Integration | Vendor | How | Secret needs |
|---|---|---|---|
| [Slack Web API](docs/slack.md) | Slack | Injecting proxy | `password` |

## Data

| Integration | Vendor | How | Secret needs |
|---|---|---|---|
| [Delphix DataOps Platform](docs/delphix.md) | Delphix | CCP-compatible API | `password` |

## Developer tools

| Integration | Vendor | How | Secret needs |
|---|---|---|---|
| [CloudBees CI / Jenkins CyberArk Credential Provider plugin](docs/cyberark-credential-provider-jenkins.md) | CloudBees | CCP-compatible API | `username`, `password` |
| [GitHub API](docs/github.md) | GitHub | Injecting proxy | `password` |
| [GitLab API](docs/gitlab.md) | GitLab | Injecting proxy | `password` |
| [HCP Terraform / Terraform Enterprise API](docs/terraform-cloud.md) | HashiCorp | Injecting proxy | `password` |
| [HashiCorp Vault API](docs/hashicorp-vault-api.md) | HashiCorp | Injecting proxy | `password` |
| [JFrog Artifactory](docs/artifactory.md) | JFrog | Injecting proxy | `password` |
| [Jenkins API](docs/jenkins.md) | Jenkins | Injecting proxy | `username`, `password` |

## Generic templates

| Integration | Vendor | How | Secret needs |
|---|---|---|---|
| [Any API: API key in a header](docs/generic-api-key-header.md) | Generic | Injecting proxy | `password` |
| [Any API: API key in the query string](docs/generic-query-key.md) | Generic | Injecting proxy | `password` |
| [Any API: Bearer token](docs/generic-bearer.md) | Generic | Injecting proxy | `password` |
| [Any API: HTTP Basic](docs/generic-basic.md) | Generic | Injecting proxy | `username`, `password` |
| [Any API: custom header from a template](docs/generic-template.md) | Generic | Injecting proxy | `password` |

## IT service management

| Integration | Vendor | How | Secret needs |
|---|---|---|---|
| [Atlassian Cloud (Jira, Confluence)](docs/atlassian-cloud.md) | Atlassian | Injecting proxy | `username`, `password` |
| [ServiceNow REST API](docs/servicenow.md) | ServiceNow | Injecting proxy | `username`, `password` |

## Identity

| Integration | Vendor | How | Secret needs |
|---|---|---|---|
| [SailPoint Identity Security Cloud](docs/sailpoint-isc.md) | SailPoint | CCP-compatible API | `password` |

## Infrastructure

| Integration | Vendor | How | Secret needs |
|---|---|---|---|
| [Dell OME iDRAC](docs/dell-ome-idrac.md) | Dell | CCP-compatible API | `password` |

## Monitoring

| Integration | Vendor | How | Secret needs |
|---|---|---|---|
| [SolarWinds DPA](docs/solarwinds-dpa.md) | SolarWinds | CCP-compatible API | `password` |

## Observability

| Integration | Vendor | How | Secret needs |
|---|---|---|---|
| [Elasticsearch API](docs/elasticsearch.md) | Elastic | Injecting proxy | `password` |
| [Grafana API](docs/grafana.md) | Grafana Labs | Injecting proxy | `password` |
| [PagerDuty REST API](docs/pagerduty.md) | PagerDuty | Injecting proxy | `password` |
| [Splunk HTTP Event Collector](docs/splunk-hec.md) | Splunk | Injecting proxy | `password` |

## Payments & messaging

| Integration | Vendor | How | Secret needs |
|---|---|---|---|
| [Stripe API](docs/stripe.md) | Stripe | Injecting proxy | `password` |
| [Twilio REST API](docs/twilio.md) | Twilio | Injecting proxy | `username`, `password` |

## Security

| Integration | Vendor | How | Secret needs |
|---|---|---|---|
| [DigiCert Trust Lifecycle Manager](docs/digicert-trust-lifecycle-manager.md) | DigiCert | CCP-compatible API | `username`, `password` |
| [Palo Alto Networks Cortex XSOAR](docs/cortex-xsoar.md) | Palo Alto Networks | CCP-compatible API | `password` |
| [Tenable Vulnerability Management](docs/tenable-vm.md) | Tenable | CCP-compatible API | `password` |
| [Venafi / Idira Certificate Manager](docs/certificate-manager.md) | Venafi (Idira) | CCP-compatible API | `password` |

## Not supported yet

- APIs that need **more than one credential header** (for example Datadog's API key plus application key): a connector injects one header.
- APIs that sign each request (**AWS SigV4**) or need an OAuth **token exchange** before each call: out of scope.
- Other CCP filters such as `UserName` or `Address` (the CCP endpoint supports Safe, Folder and Object).

## Add your own

Copy a file in `integrations/entries/`, change it, and run `go run ./tools/gen-integration-docs` to regenerate these pages. The tests check that the entry is complete, that the connector produces exactly the header or parameter you declare under `verify`, and that the generated pages are up to date. Pull requests are welcome; see [CONTRIBUTING.md](../CONTRIBUTING.md).
