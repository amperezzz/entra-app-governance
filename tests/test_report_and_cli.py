import csv
import json

from appgov.cli import main
from appgov.redact import Redactor


def test_demo_run_writes_all_reports(tmp_path):
    assert main(["--demo", "-o", str(tmp_path)]) == 0
    for name in ["findings.csv", "inventory.csv", "report.json", "report.html"]:
        assert (tmp_path / name).exists()

    report = json.loads((tmp_path / "report.json").read_text())
    assert report["summary"]["critical"] >= 1
    with (tmp_path / "inventory.csv").open() as fh:
        rows = list(csv.DictReader(fh))
    assert {r["app"] for r in rows} >= {"HR Sync Service", "Acme Mail Archiver"}

    html = (tmp_path / "report.html").read_text()
    assert "<script>alert" not in html
    assert "HR Sync Service" in html


def test_fail_on_returns_nonzero(tmp_path):
    assert main(["--demo", "-o", str(tmp_path), "--fail-on", "critical"]) == 2


def test_redacted_report_has_no_guids_or_upns(tmp_path):
    main(["--demo", "--redact", "-o", str(tmp_path)])
    text = (tmp_path / "report.html").read_text() + (tmp_path / "inventory.csv").read_text()
    assert "11111111-1111-4111-8111-111111111111" not in text
    assert "jsmith@contoso-lab.com" not in text
    assert "@redacted" in text


def test_redaction_is_stable():
    r = Redactor(True)
    a = r.text("app 22222222-2222-4222-8222-222222222222")
    assert a == r.text("app 22222222-2222-4222-8222-222222222222")
    assert a.startswith("app id-")


def test_html_escapes_app_names(tmp_path, monkeypatch):
    import appgov.sample as sample

    original = sample.sample_tenant

    def evil(now):
        data = original(now)
        data.applications[0]["displayName"] = "<script>alert(1)</script>"
        return data

    monkeypatch.setattr(sample, "sample_tenant", evil)
    main(["--demo", "-o", str(tmp_path)])
    html = (tmp_path / "report.html").read_text()
    assert "<script>alert(1)</script>" not in html
    assert "&lt;script&gt;" in html
