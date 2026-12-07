#!/usr/bin/env bash
# Creates the identity the scheduled GitHub workflow uses to scan the tenant.
#
#  - Read-only Microsoft Graph application permissions, nothing more:
#      Application.Read.All, DelegatedPermissionGrant.Read.All, AuditLog.Read.All
#  - No client secret: GitHub signs in with a federated credential (OIDC)
#    that only works for workflow runs on this repo's main branch.
#
# Run as a Global Administrator or Privileged Role Administrator (needed to
# grant admin consent).
#
# Usage: ./scripts/setup-scanner-app.sh <github-owner>/<repo>

set -euo pipefail

REPO="${1:?usage: ./scripts/setup-scanner-app.sh <github-owner>/<repo>}"
APP_NAME="entra-app-governance-scanner"
GRAPH_APP_ID="00000003-0000-0000-c000-000000000000"
PERMISSIONS=(Application.Read.All DelegatedPermissionGrant.Read.All AuditLog.Read.All)

TENANT_ID="$(az account show --query tenantId -o tsv)"
echo "Tenant: ${TENANT_ID}"
echo "Repo:   ${REPO}"
read -r -p "Continue? [y/N] " ok
[[ "${ok}" == "y" ]] || exit 1

# 1. App registration + enterprise app (service principal), reused if present.
APP_ID="$(az ad app list --display-name "${APP_NAME}" --query '[0].appId' -o tsv)"
if [[ -z "${APP_ID}" ]]; then
  APP_ID="$(az ad app create --display-name "${APP_NAME}" --sign-in-audience AzureADMyOrg --query appId -o tsv)"
  az ad sp create --id "${APP_ID}" -o none
  echo "Created app ${APP_ID}"
fi

# Make yourself an owner so the tool doesn't flag its own scanner (APP-005).
ME="$(az ad signed-in-user show --query id -o tsv)"
az ad app owner add --id "${APP_ID}" --owner-object-id "${ME}" 2>/dev/null || true

# 2. Graph application permissions. Role IDs are looked up from the Graph
#    service principal rather than hard-coded.
for perm in "${PERMISSIONS[@]}"; do
  role_id="$(az ad sp show --id "${GRAPH_APP_ID}" --query "appRoles[?value=='${perm}'].id | [0]" -o tsv)"
  az ad app permission add --id "${APP_ID}" --api "${GRAPH_APP_ID}" --api-permissions "${role_id}=Role" -o none 2>/dev/null || true
  echo "Requested ${perm}"
done

# 3. Admin consent (this is the step that actually grants the permissions).
az ad app permission admin-consent --id "${APP_ID}"
echo "Admin consent granted"

# 4. Federated credential: only workflow runs on main can sign in as this app.
SUBJECT="repo:${REPO}:ref:refs/heads/main"
if ! az ad app federated-credential list --id "${APP_ID}" --query "[?subject=='${SUBJECT}']" -o tsv | grep -q .; then
  az ad app federated-credential create --id "${APP_ID}" --parameters "{
    \"name\": \"github-main\",
    \"issuer\": \"https://token.actions.githubusercontent.com\",
    \"subject\": \"${SUBJECT}\",
    \"audiences\": [\"api://AzureADTokenExchange\"]
  }" -o none
  echo "Federated credential added for ${SUBJECT}"
fi

cat <<EOF

Done. Add these GitHub repository variables (Settings > Secrets and variables
> Actions > Variables). They are identifiers, not secrets.

  AZURE_CLIENT_ID  ${APP_ID}
  AZURE_TENANT_ID  ${TENANT_ID}

  gh variable set AZURE_CLIENT_ID -R ${REPO} -b ${APP_ID}
  gh variable set AZURE_TENANT_ID -R ${REPO} -b ${TENANT_ID}
EOF
