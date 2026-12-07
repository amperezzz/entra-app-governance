"""Pulls everything the checks need from Microsoft Graph.

Required application permissions (or delegated, when run interactively):
  Application.Read.All               app registrations, enterprise apps, app role assignments
  DelegatedPermissionGrant.Read.All  tenant-wide and per-user consent grants
  AuditLog.Read.All                  last sign-in per enterprise app (optional, needs Entra ID P1)
"""

from __future__ import annotations

import logging
from datetime import datetime, timezone

from .graph import GraphClient, GraphError
from .model import TenantData, parse_dt
from .permissions import MICROSOFT_TENANT_IDS

log = logging.getLogger(__name__)

APP_SELECT = ",".join(
    [
        "id",
        "appId",
        "displayName",
        "createdDateTime",
        "signInAudience",
        "passwordCredentials",
        "keyCredentials",
        "web",
        "spa",
        "publicClient",
    ]
)
SP_SELECT = ",".join(
    [
        "id",
        "appId",
        "displayName",
        "appOwnerOrganizationId",
        "servicePrincipalType",
        "accountEnabled",
        "appRoles",
        "passwordCredentials",
        "keyCredentials",
        "tags",
    ]
)


def collect(client: GraphClient, include_signins: bool = True, include_microsoft: bool = False) -> TenantData:
    org = client.get("organization", {"$select": "id,displayName"})["value"][0]
    tenant_id = org["id"]
    log.info("Tenant: %s", org.get("displayName"))

    applications = client.get_all("applications", {"$select": APP_SELECT, "$expand": "owners", "$top": "999"})
    log.info("App registrations: %d", len(applications))

    service_principals = client.get_all("servicePrincipals", {"$select": SP_SELECT, "$top": "999"})
    log.info("Enterprise apps (service principals): %d", len(service_principals))

    # App role assignments are read per client service principal. Microsoft
    # first-party apps are skipped unless asked for: there are hundreds and
    # they can't be changed.
    assignments: dict[str, list[dict]] = {}
    for sp in service_principals:
        if not include_microsoft and sp.get("appOwnerOrganizationId") in MICROSOFT_TENANT_IDS:
            continue
        if sp.get("servicePrincipalType") not in (None, "Application"):
            continue  # managed identities and legacy types are out of scope
        found = client.get_all(f"servicePrincipals/{sp['id']}/appRoleAssignments")
        if found:
            assignments[sp["id"]] = found
    log.info("Enterprise apps with application permissions: %d", len(assignments))

    grants = client.get_all("oauth2PermissionGrants", {"$top": "999"})
    log.info("Delegated permission grants: %d", len(grants))

    signins: dict[str, datetime | None] = {}
    signins_available = False
    if include_signins:
        try:
            rows = client.get_all("reports/servicePrincipalSignInActivities", version="beta")
            for row in rows:
                last = (row.get("lastSignInActivity") or {}).get("lastSignInDateTime")
                signins[row["appId"]] = parse_dt(last)
            signins_available = True
            log.info("Sign-in activity: %d apps", len(signins))
        except GraphError as exc:
            # 403 without AuditLog.Read.All or an Entra ID P1 license.
            log.warning("Sign-in activity unavailable, stale-app check skipped (%s)", exc.status)

    return TenantData(
        tenant_id=tenant_id,
        tenant_name=org.get("displayName", ""),
        applications=applications,
        service_principals=service_principals,
        app_role_assignments=assignments,
        oauth2_grants=grants,
        signins=signins,
        signins_available=signins_available,
        collected_at=datetime.now(timezone.utc),
    )
