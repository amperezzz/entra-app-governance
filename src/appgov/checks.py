"""Security checks. Each check takes the joined app records and returns findings.

| ID      | What it looks for                                                  |
|---------|--------------------------------------------------------------------|
| APP-001 | High-risk application permissions (no user involved)               |
| APP-002 | Tenant-wide admin consent to high-risk delegated permissions        |
| APP-003 | Credentials expired or about to expire                              |
| APP-004 | Secrets valid for longer than policy allows                         |
| APP-005 | App registrations with no owner                                    |
| APP-006 | Enterprise apps with permissions but no recent sign-in             |
| APP-007 | Insecure redirect URIs (plain http, wildcards)                     |
| APP-008 | Client secrets used where a certificate or federated credential fits |
| APP-009 | Credentials added to an enterprise app (service principal)          |
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta

from .model import AppRecord
from .permissions import application_tier, delegated_tier, severity_rank


@dataclass
class Settings:
    now: datetime
    expiry_warning_days: int = 30
    max_secret_lifetime_days: int = 180
    stale_days: int = 90
    signins_available: bool = True


@dataclass
class Finding:
    check_id: str
    severity: str
    app: AppRecord = field(repr=False)
    title: str
    detail: str
    recommendation: str

    def as_row(self) -> dict[str, str]:
        return {
            "severity": self.severity,
            "check_id": self.check_id,
            "app": self.app.display_name,
            "app_id": self.app.app_id,
            "kind": self.app.kind,
            "title": self.title,
            "detail": self.detail,
            "recommendation": self.recommendation,
        }


def _worst(severities: list[str]) -> str:
    return min(severities, key=severity_rank)


# --- individual checks ---------------------------------------------------------


def check_application_permissions(rec: AppRecord, s: Settings) -> list[Finding]:
    risky = [(res, perm, application_tier(perm)) for res, perm in rec.application_permissions if application_tier(perm)]
    if not risky:
        return []
    severity = _worst([t for _, _, t in risky])
    perms = ", ".join(sorted({f"{perm} ({res})" for res, perm, _ in risky}))
    who = "a third-party vendor" if not rec.owned_by_tenant else "this tenant"
    return [
        Finding(
            "APP-001",
            severity,
            rec,
            "High-risk application permissions",
            f"Granted without a signed-in user: {perms}. Publisher: {who}.",
            "Confirm the business need, scope it down (e.g. Sites.Selected, Exchange RBAC for Applications), "
            "and remove permissions that aren't used.",
        )
    ]


def check_delegated_consent(rec: AppRecord, s: Settings) -> list[Finding]:
    risky = [(res, scope, delegated_tier(scope)) for res, scope in rec.delegated_tenant_wide if delegated_tier(scope)]
    if not risky:
        return []
    severity = _worst([t for _, _, t in risky])
    scopes = ", ".join(sorted({f"{scope} ({res})" for res, scope, _ in risky}))
    return [
        Finding(
            "APP-002",
            severity,
            rec,
            "Tenant-wide consent to high-risk delegated permissions",
            f"Admin consented for all users: {scopes}.",
            "Review whether every user needs this. Restrict user consent and route requests through the admin consent workflow.",
        )
    ]


def check_credential_expiry(rec: AppRecord, s: Settings) -> list[Finding]:
    findings = []
    soon = s.now + timedelta(days=s.expiry_warning_days)
    active = [c for c in rec.credentials if c.end and c.end > s.now]
    for c in rec.credentials:
        if not c.end:
            continue
        label = f"{c.kind} '{c.display_name or 'unnamed'}' on the {c.source}"
        if c.end <= s.now:
            # Only noise if another credential is still valid; still worth cleaning up.
            findings.append(
                Finding(
                    "APP-003",
                    "low",
                    rec,
                    "Expired credential",
                    f"{label} expired {c.end:%Y-%m-%d}.",
                    "Delete expired credentials so the app's credential list reflects what is actually in use.",
                )
            )
        elif c.end <= soon:
            only_one = len(active) == 1
            findings.append(
                Finding(
                    "APP-003",
                    "high" if only_one else "medium",
                    rec,
                    "Credential expiring soon",
                    f"{label} expires {c.end:%Y-%m-%d}" + (" and it is the only valid credential." if only_one else "."),
                    "Rotate now: add the new credential, update the app, then remove the old one.",
                )
            )
    return findings


def check_secret_lifetime(rec: AppRecord, s: Settings) -> list[Finding]:
    findings = []
    limit = timedelta(days=s.max_secret_lifetime_days)
    for c in rec.credentials:
        if c.kind != "secret" or not (c.start and c.end) or c.end <= s.now:
            continue
        lifetime = c.end - c.start
        if lifetime > limit:
            findings.append(
                Finding(
                    "APP-004",
                    "medium",
                    rec,
                    "Long-lived client secret",
                    f"Secret '{c.display_name or 'unnamed'}' is valid for {lifetime.days} days (limit {s.max_secret_lifetime_days}).",
                    "Issue shorter-lived secrets, or enforce a maximum lifetime with an app management policy.",
                )
            )
    return findings


def check_owners(rec: AppRecord, s: Settings) -> list[Finding]:
    if rec.application is None or rec.owners:
        return []
    has_risky = any(application_tier(p) in ("critical", "high") for _, p in rec.application_permissions)
    return [
        Finding(
            "APP-005",
            "high" if has_risky else "medium",
            rec,
            "App registration has no owner",
            "Nobody is accountable for this app's credentials, permissions or retirement"
            + (", and it holds high-risk permissions." if has_risky else "."),
            "Assign at least two owners (a person and a team or group-managed account).",
        )
    ]


def check_stale(rec: AppRecord, s: Settings) -> list[Finding]:
    if not s.signins_available or rec.service_principal is None:
        return []
    has_access = bool(rec.application_permissions or rec.delegated_tenant_wide)
    if not has_access:
        return []
    cutoff = s.now - timedelta(days=s.stale_days)
    if rec.last_sign_in and rec.last_sign_in >= cutoff:
        return []
    when = f"last sign-in {rec.last_sign_in:%Y-%m-%d}" if rec.last_sign_in else "no sign-in recorded"
    return [
        Finding(
            "APP-006",
            "medium",
            rec,
            "Unused app still holds permissions",
            f"{when.capitalize()}, older than {s.stale_days} days, but permissions are still granted.",
            "Disable the enterprise app, wait a cycle for complaints, then delete it or remove its grants.",
        )
    ]


def check_redirect_uris(rec: AppRecord, s: Settings) -> list[Finding]:
    app = rec.application
    if not app:
        return []
    uris = list((app.get("web") or {}).get("redirectUris") or []) + list((app.get("spa") or {}).get("redirectUris") or [])
    findings = []
    for uri in uris:
        lowered = uri.lower()
        local = lowered.startswith(("http://localhost", "http://127.0.0.1"))
        if "*" in uri:
            findings.append(
                Finding(
                    "APP-007",
                    "high",
                    rec,
                    "Wildcard redirect URI",
                    f"Redirect URI '{uri}' contains a wildcard.",
                    "Replace with exact URIs. Wildcards let an attacker-controlled subdomain receive tokens or codes.",
                )
            )
        elif lowered.startswith("http://") and not local:
            findings.append(
                Finding(
                    "APP-007",
                    "high",
                    rec,
                    "Redirect URI over plain HTTP",
                    f"Redirect URI '{uri}' is not HTTPS.",
                    "Use HTTPS. Authorization codes and tokens sent over HTTP can be intercepted.",
                )
            )
    return findings


def check_secret_vs_certificate(rec: AppRecord, s: Settings) -> list[Finding]:
    if not rec.owned_by_tenant:
        return []
    secrets = [c for c in rec.credentials if c.kind == "secret" and c.end and c.end > s.now]
    if not secrets:
        return []
    return [
        Finding(
            "APP-008",
            "low",
            rec,
            "Uses client secrets",
            f"{len(secrets)} active client secret(s).",
            "Prefer federated credentials (workload identity federation) for CI/CD and Azure workloads, "
            "or certificates stored in Key Vault. Secrets are easy to leak in code and logs.",
        )
    ]


def check_sp_credentials(rec: AppRecord, s: Settings) -> list[Finding]:
    sp_creds = [c for c in rec.credentials if c.source == "enterprise app" and c.end and c.end > s.now]
    if not sp_creds:
        return []
    severity = "high" if not rec.owned_by_tenant else "medium"
    return [
        Finding(
            "APP-009",
            severity,
            rec,
            "Credential added directly to an enterprise app",
            f"{len(sp_creds)} active credential(s) on the service principal"
            + (" of a third-party app." if not rec.owned_by_tenant else "."),
            "Credentials normally live on the app registration. Ones added to a service principal are a known "
            "persistence technique (MITRE ATT&CK T1098.001); confirm who added them and why.",
        )
    ]


ALL_CHECKS = [
    check_application_permissions,
    check_delegated_consent,
    check_credential_expiry,
    check_secret_lifetime,
    check_owners,
    check_stale,
    check_redirect_uris,
    check_secret_vs_certificate,
    check_sp_credentials,
]


def run_checks(records: list[AppRecord], settings: Settings) -> list[Finding]:
    findings = [f for rec in records for check in ALL_CHECKS for f in check(rec, settings)]
    return sorted(findings, key=lambda f: (severity_rank(f.severity), f.check_id, f.app.display_name.lower()))
