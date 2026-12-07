"""Joins raw Graph data into one record per application.

The same app shows up in Entra in two places, and this module is where they
are joined:

* **App registration** (``/applications``): the app's definition. It only
  exists in the tenant that built the app, and it holds the client ID,
  redirect URIs, credentials and the permissions the app *requests*.
* **Enterprise app** (``/servicePrincipals``): the app's identity in *this*
  tenant. Every app used here has one, including third-party SaaS apps whose
  registration lives in the vendor's tenant. Permissions are actually
  *granted* to it, and sign-ins happen through it.

Both share an ``appId`` (client ID), which is the join key.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone

from .permissions import MICROSOFT_TENANT_IDS


@dataclass
class TenantData:
    tenant_id: str
    tenant_name: str
    applications: list[dict]
    service_principals: list[dict]
    app_role_assignments: dict[str, list[dict]]  # client SP object id -> assignments
    oauth2_grants: list[dict]
    signins: dict[str, datetime | None]  # appId -> last sign-in
    signins_available: bool
    collected_at: datetime


@dataclass
class Credential:
    kind: str  # "secret" or "certificate"
    source: str  # "app registration" or "enterprise app"
    display_name: str
    start: datetime | None
    end: datetime | None


@dataclass
class AppRecord:
    app_id: str
    display_name: str
    application: dict | None  # app registration, if it lives in this tenant
    service_principal: dict | None  # enterprise app, if instantiated here
    owned_by_tenant: bool
    publisher_tenant_id: str | None
    owners: list[str] = field(default_factory=list)
    application_permissions: list[tuple[str, str]] = field(default_factory=list)  # (resource, permission)
    delegated_tenant_wide: list[tuple[str, str]] = field(default_factory=list)  # (resource, scope)
    delegated_user_grants: int = 0
    credentials: list[Credential] = field(default_factory=list)
    last_sign_in: datetime | None = None

    @property
    def kind(self) -> str:
        if self.application is not None and self.service_principal is not None:
            return "App registration + enterprise app"
        if self.application is not None:
            return "App registration only (not instantiated)"
        if self.owned_by_tenant:
            return "Enterprise app (this tenant)"
        return "Enterprise app (third-party)"

    @property
    def is_microsoft(self) -> bool:
        return self.publisher_tenant_id in MICROSOFT_TENANT_IDS


def parse_dt(value: str | None) -> datetime | None:
    if not value:
        return None
    # Graph returns ISO 8601 with a trailing Z and up to 7 fractional digits.
    value = value.replace("Z", "+00:00")
    if "." in value:
        head, rest = value.split(".", 1)
        frac, _, tz = rest.partition("+")
        value = f"{head}.{frac[:6]}+{tz}" if tz else f"{head}.{frac[:6]}"
    dt = datetime.fromisoformat(value)
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def _credentials(obj: dict, source: str) -> list[Credential]:
    creds = []
    for c in obj.get("passwordCredentials") or []:
        creds.append(
            Credential("secret", source, c.get("displayName") or "", parse_dt(c.get("startDateTime")), parse_dt(c.get("endDateTime")))
        )
    for c in obj.get("keyCredentials") or []:
        creds.append(
            Credential("certificate", source, c.get("displayName") or "", parse_dt(c.get("startDateTime")), parse_dt(c.get("endDateTime")))
        )
    return creds


def build_records(data: TenantData, include_microsoft: bool = False) -> list[AppRecord]:
    sp_by_id = {sp["id"]: sp for sp in data.service_principals}
    sp_by_app_id = {sp["appId"]: sp for sp in data.service_principals}
    app_by_app_id = {app["appId"]: app for app in data.applications}

    # Resource SP object id -> {appRoleId: permission name}
    role_names = {
        sp["id"]: {r["id"]: r.get("value") or r.get("displayName") for r in sp.get("appRoles") or []} for sp in data.service_principals
    }

    records: list[AppRecord] = []
    for app_id in sorted(set(app_by_app_id) | set(sp_by_app_id)):
        app = app_by_app_id.get(app_id)
        sp = sp_by_app_id.get(app_id)
        publisher = (sp or {}).get("appOwnerOrganizationId")
        owned = app is not None or publisher == data.tenant_id

        rec = AppRecord(
            app_id=app_id,
            display_name=(app or sp or {}).get("displayName") or app_id,
            application=app,
            service_principal=sp,
            owned_by_tenant=owned,
            publisher_tenant_id=publisher if publisher else (data.tenant_id if app else None),
        )
        if rec.is_microsoft and not include_microsoft:
            continue

        if app:
            rec.owners = [o.get("userPrincipalName") or o.get("displayName") or o.get("id") for o in app.get("owners") or []]
            rec.credentials.extend(_credentials(app, "app registration"))

        if sp:
            rec.credentials.extend(_credentials(sp, "enterprise app"))
            for a in data.app_role_assignments.get(sp["id"], []):
                resource = sp_by_id.get(a.get("resourceId"), {})
                name = role_names.get(a.get("resourceId"), {}).get(a.get("appRoleId"), a.get("appRoleId"))
                rec.application_permissions.append((resource.get("displayName") or a.get("resourceDisplayName") or "?", name))
            for g in data.oauth2_grants:
                if g.get("clientId") != sp["id"]:
                    continue
                resource = sp_by_id.get(g.get("resourceId"), {}).get("displayName", "?")
                if g.get("consentType") == "AllPrincipals":
                    for scope in (g.get("scope") or "").split():
                        rec.delegated_tenant_wide.append((resource, scope))
                else:
                    rec.delegated_user_grants += 1
            rec.last_sign_in = data.signins.get(app_id)

        records.append(rec)
    return records
