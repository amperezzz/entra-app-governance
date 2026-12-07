from datetime import datetime, timedelta, timezone

import pytest

from appgov.checks import Settings, run_checks
from appgov.model import build_records, parse_dt
from appgov.sample import sample_tenant

NOW = datetime(2026, 6, 1, tzinfo=timezone.utc)


@pytest.fixture
def data():
    return sample_tenant(NOW)


@pytest.fixture
def findings(data):
    return run_checks(build_records(data), Settings(now=NOW))


def ids_for(findings, app):
    return {f.check_id for f in findings if f.app.display_name == app}


def test_microsoft_first_party_apps_are_excluded_by_default(data):
    names = {r.display_name for r in build_records(data)}
    assert "Microsoft Graph" not in names
    assert "Microsoft Teams" not in names
    assert "HR Sync Service" in names


def test_microsoft_apps_included_on_request(data):
    names = {r.display_name for r in build_records(data, include_microsoft=True)}
    assert "Microsoft Teams" in names


def test_app_kinds_distinguish_registration_and_enterprise_app(data):
    kinds = {r.display_name: r.kind for r in build_records(data)}
    assert kinds["HR Sync Service"] == "App registration + enterprise app"
    assert kinds["Acme Mail Archiver"] == "Enterprise app (third-party)"


def test_clean_app_has_no_findings(findings):
    assert ids_for(findings, "GitHub Actions Deploy") == set()


def test_critical_application_permission(findings):
    hr = [f for f in findings if f.app.display_name == "HR Sync Service" and f.check_id == "APP-001"]
    assert hr[0].severity == "critical"
    assert "Directory.ReadWrite.All" in hr[0].detail


def test_exchange_full_access_resolved_from_resource_app_roles(findings):
    acme = [f for f in findings if f.app.display_name == "Acme Mail Archiver" and f.check_id == "APP-001"][0]
    assert "full_access_as_app (Office 365 Exchange Online)" in acme.detail
    assert "third-party" in acme.detail


def test_delegated_tenant_wide_consent_is_one_tier_lower(findings):
    qs = [f for f in findings if f.app.display_name == "QuickSurvey Pro" and f.check_id == "APP-002"][0]
    assert qs.severity == "medium"  # Mail.Send / Files.ReadWrite.All are "high" as application permissions
    assert "Mail.Send" in qs.detail


def test_user_level_consent_is_not_flagged(findings):
    assert "APP-002" not in ids_for(findings, "Internal Portal")


def test_only_credential_expiring_is_high(findings):
    exp = [f for f in findings if f.app.display_name == "Legacy Reporting Tool" and f.check_id == "APP-003"][0]
    assert exp.severity == "high"
    assert "only valid credential" in exp.detail


def test_expired_credential_is_low(findings):
    exp = [f for f in findings if f.app.display_name == "Internal Portal" and f.check_id == "APP-003"][0]
    assert exp.severity == "low"
    assert exp.title == "Expired credential"


def test_ownerless_app_with_critical_permission_is_high(findings):
    own = [f for f in findings if f.check_id == "APP-005"]
    assert [f.app.display_name for f in own] == ["HR Sync Service"]
    assert own[0].severity == "high"


def test_stale_apps(findings):
    stale = {f.app.display_name for f in findings if f.check_id == "APP-006"}
    assert stale == {"Legacy Reporting Tool", "QuickSurvey Pro"}


def test_stale_check_skipped_without_signin_data(data):
    findings = run_checks(build_records(data), Settings(now=NOW, signins_available=False))
    assert not any(f.check_id == "APP-006" for f in findings)


def test_redirect_uris(findings):
    uri = {(f.app.display_name, f.title) for f in findings if f.check_id == "APP-007"}
    assert ("Internal Portal", "Wildcard redirect URI") in uri
    assert ("Legacy Reporting Tool", "Redirect URI over plain HTTP") in uri
    # http://localhost is allowed for local development
    assert not any("localhost" in f.detail for f in findings if f.check_id == "APP-007")


def test_service_principal_credential_on_third_party_app_is_high(findings):
    sp = [f for f in findings if f.check_id == "APP-009"]
    assert [(f.app.display_name, f.severity) for f in sp] == [("PDF Tools Online", "high")]


def test_findings_sorted_worst_first(findings):
    order = ["critical", "high", "medium", "low", "info"]
    ranks = [order.index(f.severity) for f in findings]
    assert ranks == sorted(ranks)


def test_secret_lifetime_threshold_is_configurable(data):
    loose = run_checks(build_records(data), Settings(now=NOW, max_secret_lifetime_days=1000))
    assert not any(f.check_id == "APP-004" for f in loose)


@pytest.mark.parametrize(
    "raw,expected",
    [
        ("2026-01-02T03:04:05Z", datetime(2026, 1, 2, 3, 4, 5, tzinfo=timezone.utc)),
        ("2026-01-02T03:04:05.1234567Z", datetime(2026, 1, 2, 3, 4, 5, 123456, tzinfo=timezone.utc)),
        ("2026-01-02T03:04:05", datetime(2026, 1, 2, 3, 4, 5, tzinfo=timezone.utc)),
        (None, None),
    ],
)
def test_parse_dt(raw, expected):
    assert parse_dt(raw) == expected


def test_expiry_window_boundary(data):
    # The Legacy Reporting Tool secret expires in 10 days: outside a 5-day window.
    narrow = run_checks(build_records(data), Settings(now=NOW, expiry_warning_days=5))
    assert not any(f.check_id == "APP-003" and f.app.display_name == "Legacy Reporting Tool" for f in narrow)
    assert NOW + timedelta(days=10) > NOW + timedelta(days=5)
