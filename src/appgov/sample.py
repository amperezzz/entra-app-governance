"""A fictional tenant ("Contoso Lab") used by --demo mode and the tests.

Every check has at least one app that trips it, plus a clean app that should
produce no findings. Dates are relative to ``now`` so the demo report always
looks the same no matter when it runs.
"""

from __future__ import annotations

from datetime import datetime, timedelta

from .model import TenantData

TENANT = "11111111-1111-4111-8111-111111111111"
VENDOR_A = "22222222-2222-4222-8222-222222222222"
VENDOR_B = "33333333-3333-4333-8333-333333333333"
MICROSOFT = "f8cdef31-a31e-4b4a-93e4-5f571e91255a"

GRAPH_SP = "aaaaaaaa-0000-4000-8000-000000000001"
EXO_SP = "aaaaaaaa-0000-4000-8000-000000000002"

ROLE = {  # Microsoft Graph app role IDs in this fake tenant
    "Mail.ReadWrite": "bbbbbbbb-0000-4000-8000-000000000001",
    "Directory.ReadWrite.All": "bbbbbbbb-0000-4000-8000-000000000002",
    "User.Read.All": "bbbbbbbb-0000-4000-8000-000000000003",
    "Sites.Read.All": "bbbbbbbb-0000-4000-8000-000000000004",
    "AppRoleAssignment.ReadWrite.All": "bbbbbbbb-0000-4000-8000-000000000005",
    "Calendars.Read": "bbbbbbbb-0000-4000-8000-000000000006",
}
EXO_FULL_ACCESS = "cccccccc-0000-4000-8000-000000000001"


def _iso(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def _secret(name: str, start: datetime, end: datetime) -> dict:
    return {"displayName": name, "startDateTime": _iso(start), "endDateTime": _iso(end)}


def _app(n: int, name: str, owners: list[str] | None = None, **extra) -> dict:
    return {
        "id": f"dddddddd-0000-4000-8000-{n:012d}",
        "appId": f"eeeeeeee-0000-4000-8000-{n:012d}",
        "displayName": name,
        "signInAudience": "AzureADMyOrg",
        "owners": [{"id": f"ffffffff-0000-4000-8000-{i:012d}", "userPrincipalName": upn} for i, upn in enumerate(owners or [])],
        "passwordCredentials": extra.pop("secrets", []),
        "keyCredentials": extra.pop("certs", []),
        "web": {"redirectUris": extra.pop("web_uris", [])},
        "spa": {"redirectUris": extra.pop("spa_uris", [])},
        **extra,
    }


def _sp(n: int, name: str, publisher: str, app_id: str | None = None, **extra) -> dict:
    return {
        "id": f"99999999-0000-4000-8000-{n:012d}",
        "appId": app_id or f"eeeeeeee-0000-4000-8000-{n:012d}",
        "displayName": name,
        "appOwnerOrganizationId": publisher,
        "servicePrincipalType": "Application",
        "accountEnabled": True,
        "appRoles": [],
        "passwordCredentials": extra.pop("secrets", []),
        "keyCredentials": [],
        **extra,
    }


def _assign(role: str, resource: str = GRAPH_SP) -> dict:
    return {"resourceId": resource, "appRoleId": role}


def sample_tenant(now: datetime) -> TenantData:
    d = lambda days: now + timedelta(days=days)  # noqa: E731

    graph = _sp(
        900,
        "Microsoft Graph",
        MICROSOFT,
        app_id="00000003-0000-0000-c000-000000000000",
        appRoles=[{"id": rid, "value": name} for name, rid in ROLE.items()],
    )
    graph["id"] = GRAPH_SP
    exo = _sp(
        901,
        "Office 365 Exchange Online",
        MICROSOFT,
        app_id="00000002-0000-0ff1-ce00-000000000000",
        appRoles=[{"id": EXO_FULL_ACCESS, "value": "full_access_as_app"}],
    )
    exo["id"] = EXO_SP
    teams = _sp(902, "Microsoft Teams", MICROSOFT)

    apps = [
        # 1. Ownerless, long-lived secret, critical permission.
        _app(1, "HR Sync Service", secrets=[_secret("prod", d(-200), d(530))]),
        # 2. Only credential about to expire, insecure redirect, unused for months.
        _app(
            2,
            "Legacy Reporting Tool",
            owners=["jsmith@contoso-lab.com"],
            secrets=[_secret("2024 secret", d(-170), d(10))],
            web_uris=["http://reports.contoso-lab.local/auth"],
        ),
        # 3. Wildcard redirect and an expired secret left behind; uses a certificate.
        _app(
            3,
            "Internal Portal",
            owners=["jsmith@contoso-lab.com", "platform-team@contoso-lab.com"],
            secrets=[_secret("old", d(-400), d(-35))],
            certs=[_secret("portal-cert", d(-30), d(335))],
            spa_uris=["https://*.contoso-lab.com/signin", "http://localhost:3000"],
        ),
        # 4. Clean: federated credential only (none listed here), owners, low permission.
        _app(4, "GitHub Actions Deploy", owners=["platform-team@contoso-lab.com"]),
    ]

    sps = [
        graph,
        exo,
        teams,
        _sp(1, "HR Sync Service", TENANT),
        _sp(2, "Legacy Reporting Tool", TENANT),
        _sp(3, "Internal Portal", TENANT),
        _sp(4, "GitHub Actions Deploy", TENANT),
        # Third-party apps: registrations live in the vendors' tenants.
        _sp(10, "Acme Mail Archiver", VENDOR_A),
        _sp(11, "QuickSurvey Pro", VENDOR_B),
        _sp(12, "PDF Tools Online", VENDOR_B, secrets=[_secret("added-later", d(-3), d(362))]),
    ]

    sp = {s["displayName"]: s["id"] for s in sps}
    assignments = {
        sp["HR Sync Service"]: [_assign(ROLE["User.Read.All"]), _assign(ROLE["Directory.ReadWrite.All"])],
        sp["Legacy Reporting Tool"]: [_assign(ROLE["Sites.Read.All"])],
        sp["GitHub Actions Deploy"]: [_assign(ROLE["Calendars.Read"])],
        sp["Acme Mail Archiver"]: [_assign(EXO_FULL_ACCESS, EXO_SP), _assign(ROLE["Mail.ReadWrite"])],
        sp["PDF Tools Online"]: [_assign(ROLE["AppRoleAssignment.ReadWrite.All"])],
    }
    grants = [
        {
            "clientId": sp["QuickSurvey Pro"],
            "resourceId": GRAPH_SP,
            "consentType": "AllPrincipals",
            "scope": "User.Read Mail.Send Files.ReadWrite.All offline_access",
        },
        {"clientId": sp["Internal Portal"], "resourceId": GRAPH_SP, "consentType": "Principal", "scope": "User.Read"},
    ]
    signins = {
        _app(1, "")["appId"]: d(-1),
        _app(2, "")["appId"]: d(-200),
        _app(3, "")["appId"]: d(-2),
        _app(4, "")["appId"]: d(-1),
        sps[7]["appId"]: d(-1),
        sps[8]["appId"]: None,
        sps[9]["appId"]: d(-5),
    }

    return TenantData(
        tenant_id=TENANT,
        tenant_name="Contoso Lab (demo data)",
        applications=apps,
        service_principals=sps,
        app_role_assignments=assignments,
        oauth2_grants=grants,
        signins=signins,
        signins_available=True,
        collected_at=now,
    )
