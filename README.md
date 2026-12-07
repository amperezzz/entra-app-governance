# Entra ID App Governance

[![ci](https://github.com/amperezzz/entra-app-governance/actions/workflows/ci.yml/badge.svg)](https://github.com/amperezzz/entra-app-governance/actions/workflows/ci.yml)

A Python tool that inventories every **app registration** and **enterprise app** in a Microsoft Entra ID tenant through Microsoft Graph and flags the things attackers look for: over-privileged permissions, risky admin consent, credentials that are about to break or were planted, apps nobody owns, and apps nobody uses.

It runs locally with your Azure CLI login, or weekly in GitHub Actions with **OIDC and read-only permissions**, and produces CSV, JSON and an HTML report.

![Demo report](docs/demo-report.png)

*Demo report generated from built-in sample data (`--demo`), so no real tenant is shown.*

## Why this matters

OAuth apps are one of the quietest ways into a Microsoft 365 tenant. An app with `Mail.ReadWrite` as an application permission can read every mailbox without any user signing in, and MFA and Conditional Access for users don't stop it. Consent phishing, forgotten integrations that still hold permissions, and credentials added to an existing app for persistence (MITRE ATT&CK [T1098.001](https://attack.mitre.org/techniques/T1098/001/)) are common findings in incident response. Most tenants have never looked at this list end to end.

## App registration vs. enterprise app

Entra shows the same app in two places, and the difference drives how this tool works:

| | App registration | Enterprise app |
|---|---|---|
| Graph object | `application` | `servicePrincipal` |
| What it is | The app's **definition** (blueprint) | The app's **identity in a tenant** (instance) |
| Where it exists | Only in the tenant that built the app | In every tenant that uses the app |
| What lives there | Client ID, redirect URIs, credentials, *requested* permissions | *Granted* permissions and consent, user assignment, SSO, sign-in logs, Conditional Access target |
| Third-party SaaS app | In the vendor's tenant, not yours | In your tenant |

Both share the `appId` (client ID), which is how the tool joins them into one record. Requested permissions on the registration don't grant anything; what matters is what was granted to the enterprise app, so permissions are read from the service principal's app role assignments and OAuth2 grants.

## Checks

| ID | Check | Severity |
|---|---|---|
| APP-001 | High-risk **application** permissions (e.g. `RoleManagement.ReadWrite.Directory`, `Mail.ReadWrite`, `full_access_as_app`) | critical / high / medium by permission |
| APP-002 | **Tenant-wide admin consent** to high-risk delegated permissions | one tier below the application equivalent |
| APP-003 | Credentials expired, or expiring soon (high if it's the app's only valid credential) | low / medium / high |
| APP-004 | Client secrets valid longer than the policy limit (default 180 days) | medium |
| APP-005 | App registrations with **no owner** | medium, high with risky permissions |
| APP-006 | Enterprise apps that still hold permissions but haven't signed in for 90 days | medium |
| APP-007 | Wildcard or plain-HTTP redirect URIs (localhost allowed) | high |
| APP-008 | Client secrets in use where federated credentials or certificates fit | low |
| APP-009 | Credentials added directly to an enterprise app (a persistence technique) | high for third-party apps |

Permission risk tiers live in [`src/appgov/permissions.py`](src/appgov/permissions.py):

- **critical:** permissions that can be turned into tenant takeover. For example, `AppRoleAssignment.ReadWrite.All` lets an app grant itself any other permission.
- **high:** bulk access to user data.
- **medium:** broad directory read.

Microsoft first-party apps are excluded by default, since you can't change them.

## Quick start

### Try it without a tenant

```bash
git clone https://github.com/amperezzz/entra-app-governance
cd entra-app-governance
python -m venv .venv && source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -e ".[dev]"
entra-app-governance --demo
open reports/report.html                             # Windows: start reports\report.html
```

### Scan your tenant from your machine

Requires the Azure CLI and an account with at least **Global Reader** (or Application Administrator).

```bash
az login --tenant <tenant-id> --allow-no-subscriptions
entra-app-governance --redact
```

The Azure CLI's token usually can't read sign-in activity, so the unused-app check (APP-006) is skipped locally. The scheduled workflow below runs every check.

### Options

```
--redact              replace tenant/app/object IDs and UPNs with stable placeholders
--expiry-days N       credential expiry warning window (default 30)
--max-secret-days N   maximum acceptable secret lifetime (default 180)
--stale-days N        unused-app threshold (default 90)
--no-signins          skip sign-in activity
--include-microsoft   include Microsoft first-party apps
--fail-on SEVERITY    exit 2 if any finding is at or above SEVERITY (for CI)
-o, --output-dir DIR  where to write reports (default reports/)
```

## Scheduled scan with GitHub Actions (no secrets)

1. Run the setup script as a Global Administrator or Privileged Role Administrator:
   ```bash
   ./scripts/setup-scanner-app.sh <github-user>/entra-app-governance
   ```
   It creates an app with **read-only** Graph permissions (`Application.Read.All`, `DelegatedPermissionGrant.Read.All`, `AuditLog.Read.All`), grants admin consent, and adds a **federated credential** that only trusts workflow runs on this repo's `main` branch. No client secret is created.
2. Add the two values it prints, `AZURE_CLIENT_ID` and `AZURE_TENANT_ID`, as repository **variables**.
3. Run **scheduled-scan** from the Actions tab. After that it runs every Monday. Each run posts a findings table to the job summary and uploads the full report as an artifact. It fails if anything is high or critical.

Reports from the workflow are always **redacted**, because artifacts on a public repository can be downloaded by other GitHub users.

## Design decisions

- **Read-only by design.** The tool only issues `GET` requests, and the scanner identity has no write permissions. A security tool shouldn't become a new attack path.
- **Least-privilege permissions.** `DelegatedPermissionGrant.Read.All` instead of `Directory.Read.All`, and sign-in data is optional so the tool still works without `AuditLog.Read.All` or an Entra ID P1 license.
- **Federated credentials instead of secrets** for the scheduled scan. The scanner itself would flag a long-lived secret (APP-004, APP-008).
- **Plain `requests` instead of the Graph SDK.** Every Graph call, page and retry is visible in [`graph.py`](src/appgov/graph.py), which handles `@odata.nextLink` paging and `429` throttling with `Retry-After`.
- **Delegated permissions score one tier lower** than application permissions, because they're limited to what the signed-in user can already do.
- **Tested without a tenant.** A fictional tenant in [`sample.py`](src/appgov/sample.py) trips every check, plus one clean app that must produce no findings. It drives both `--demo` and the test suite.

## Project layout

```
src/appgov/
  graph.py        Graph client: token cache, paging, throttling
  collect.py      what is read from Graph, and why
  model.py        joins app registrations and enterprise apps by appId
  permissions.py  permission risk tiers
  checks.py       APP-001 to APP-009
  report.py       CSV, JSON, HTML output
  redact.py       ID and UPN redaction
  sample.py       demo tenant
  cli.py          command line
tests/            pytest suite (no network)
scripts/          scanner app setup (OIDC, read-only)
```

## Roadmap

- [ ] Highlight permissions *requested* by app registrations but never consented
- [ ] Track changes between scans (new apps, new permissions, new credentials)
- [ ] Sentinel / Log Analytics output for alerting on new high-risk grants
- [ ] Check app management policies and the tenant's user consent setting

## License

MIT
