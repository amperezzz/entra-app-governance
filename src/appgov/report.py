"""Writes findings and inventory as CSV, JSON and a self-contained HTML report."""

from __future__ import annotations

import csv
import html
import json
from collections import Counter
from pathlib import Path

from .checks import Finding
from .model import AppRecord, TenantData
from .permissions import SEVERITY_ORDER, severity_rank
from .redact import Redactor

FINDING_FIELDS = ["severity", "check_id", "app", "app_id", "kind", "title", "detail", "recommendation"]

INVENTORY_FIELDS = [
    "app",
    "app_id",
    "kind",
    "publisher",
    "owners",
    "application_permissions",
    "tenant_wide_delegated",
    "user_consents",
    "secrets",
    "certificates",
    "next_credential_expiry",
    "last_sign_in",
    "findings",
    "worst_severity",
]


def inventory_rows(records: list[AppRecord], findings: list[Finding], data: TenantData) -> list[dict]:
    by_app: dict[str, list[Finding]] = {}
    for f in findings:
        by_app.setdefault(f.app.app_id, []).append(f)

    rows = []
    for r in records:
        fs = by_app.get(r.app_id, [])
        future = sorted(c.end for c in r.credentials if c.end and c.end > data.collected_at)
        if r.service_principal is None:
            last = "n/a (no enterprise app)"
        elif not data.signins_available:
            last = "unknown"
        else:
            last = r.last_sign_in.strftime("%Y-%m-%d") if r.last_sign_in else "never / >retention"
        rows.append(
            {
                "app": r.display_name,
                "app_id": r.app_id,
                "kind": r.kind,
                "publisher": "this tenant" if r.owned_by_tenant else (r.publisher_tenant_id or "unknown"),
                "owners": "; ".join(r.owners) if r.application is not None else "n/a",
                "application_permissions": "; ".join(sorted({p for _, p in r.application_permissions})),
                "tenant_wide_delegated": "; ".join(sorted({s for _, s in r.delegated_tenant_wide})),
                "user_consents": r.delegated_user_grants,
                "secrets": sum(c.kind == "secret" for c in r.credentials),
                "certificates": sum(c.kind == "certificate" for c in r.credentials),
                "next_credential_expiry": future[0].strftime("%Y-%m-%d") if future else "",
                "last_sign_in": last,
                "findings": len(fs),
                "worst_severity": min((f.severity for f in fs), key=severity_rank) if fs else "none",
            }
        )
    return sorted(rows, key=lambda x: (severity_rank(x["worst_severity"]), x["app"].lower()))


def write_reports(
    out_dir: Path, data: TenantData, records: list[AppRecord], findings: list[Finding], redactor: Redactor
) -> dict[str, Path]:
    out_dir.mkdir(parents=True, exist_ok=True)
    finding_rows = [redactor.row(f.as_row()) for f in findings]
    inv_rows = [redactor.row(r) for r in inventory_rows(records, findings, data)]
    tenant = redactor.text(data.tenant_name)
    counts = Counter(f.severity for f in findings)

    paths = {
        "findings_csv": out_dir / "findings.csv",
        "inventory_csv": out_dir / "inventory.csv",
        "json": out_dir / "report.json",
        "html": out_dir / "report.html",
    }
    _write_csv(paths["findings_csv"], finding_rows, FINDING_FIELDS)
    _write_csv(paths["inventory_csv"], inv_rows, INVENTORY_FIELDS)
    paths["json"].write_text(
        json.dumps(
            {
                "tenant": tenant,
                "collected_at": data.collected_at.isoformat(),
                "sign_in_data": data.signins_available,
                "summary": {s: counts.get(s, 0) for s in SEVERITY_ORDER},
                "findings": finding_rows,
                "inventory": inv_rows,
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    paths["html"].write_text(render_html(tenant, data, finding_rows, inv_rows, counts), encoding="utf-8")
    return paths


def _write_csv(path: Path, rows: list[dict], fields: list[str]) -> None:
    with path.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=fields, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(rows)


def _e(value: object) -> str:
    return html.escape(str(value))


def render_html(tenant: str, data: TenantData, findings: list[dict], inventory: list[dict], counts: Counter) -> str:
    cards = "".join(
        f'<button class="card sev-{s}" data-sev="{s}"><span class="n">{counts.get(s, 0)}</span><span>{s}</span></button>'
        for s in SEVERITY_ORDER[:4]
    )
    finding_rows = (
        "".join(
            f'<tr data-sev="{_e(f["severity"])}"><td><span class="badge sev-{_e(f["severity"])}">{_e(f["severity"])}</span></td>'
            f'<td>{_e(f["check_id"])}</td><td><strong>{_e(f["app"])}</strong><div class="muted">{_e(f["kind"])}</div></td>'
            f"<td><strong>{_e(f['title'])}</strong><div>{_e(f['detail'])}</div></td><td>{_e(f['recommendation'])}</td></tr>"
            for f in findings
        )
        or '<tr><td colspan="5">No findings.</td></tr>'
    )
    inv_rows = "".join(
        f'<tr><td><strong>{_e(r["app"])}</strong><div class="muted mono">{_e(r["app_id"])}</div></td><td>{_e(r["kind"])}</td>'
        f"<td>{_e(r['publisher'])}</td><td>{_e(r['owners'])}</td><td>{_e(r['application_permissions'])}</td>"
        f"<td>{_e(r['tenant_wide_delegated'])}</td><td>{_e(r['next_credential_expiry'])}</td><td>{_e(r['last_sign_in'])}</td>"
        f'<td><span class="badge sev-{_e(r["worst_severity"])}">{_e(r["findings"])}</span></td></tr>'
        for r in inventory
    )
    signin_note = (
        ""
        if data.signins_available
        else (
            '<p class="warn">Sign-in activity was unavailable (needs AuditLog.Read.All and Entra ID P1), so the unused-app check was skipped.</p>'
        )
    )
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Entra app governance report: {_e(tenant)}</title>
<style>
:root{{--bg:#f7f8fa;--fg:#1b1f24;--muted:#5f6b7a;--line:#dde2e8;--card:#fff;
--critical:#8b1a1a;--high:#c0392b;--medium:#b9770e;--low:#2e6da4;--none:#3c7d3c}}
*{{box-sizing:border-box}}body{{margin:0;font:14px/1.5 system-ui,-apple-system,Segoe UI,sans-serif;background:var(--bg);color:var(--fg)}}
main{{max-width:1280px;margin:0 auto;padding:32px 24px}}h1{{margin:0 0 4px;font-size:24px}}h2{{margin:32px 0 12px;font-size:18px}}
.muted{{color:var(--muted);font-size:12px}}.mono{{font-family:ui-monospace,Consolas,monospace}}.warn{{background:#fff4e0;border:1px solid #f0c36d;padding:8px 12px;border-radius:6px}}
.cards{{display:flex;gap:12px;flex-wrap:wrap;margin:20px 0}}
.card{{background:var(--card);border:1px solid var(--line);border-left:6px solid;border-radius:8px;padding:12px 18px;min-width:130px;text-align:left;cursor:pointer;font:inherit;text-transform:capitalize}}
.card .n{{display:block;font-size:28px;font-weight:700}}.card.active{{outline:2px solid var(--fg)}}
.sev-critical{{border-color:var(--critical)}}.sev-high{{border-color:var(--high)}}.sev-medium{{border-color:var(--medium)}}.sev-low{{border-color:var(--low)}}
table{{width:100%;border-collapse:collapse;background:var(--card);border:1px solid var(--line);border-radius:8px;overflow:hidden}}
th,td{{padding:10px 12px;border-bottom:1px solid var(--line);vertical-align:top;text-align:left}}th{{background:#eef1f5;font-size:12px;text-transform:uppercase;letter-spacing:.03em;color:var(--muted)}}
.badge{{display:inline-block;padding:2px 8px;border-radius:10px;color:#fff;font-size:12px;font-weight:600;text-transform:capitalize}}
.badge.sev-critical{{background:var(--critical)}}.badge.sev-high{{background:var(--high)}}.badge.sev-medium{{background:var(--medium)}}.badge.sev-low{{background:var(--low)}}.badge.sev-none{{background:var(--none)}}
#findings td:nth-child(2),#findings td:nth-child(1){{white-space:nowrap}}
.explain{{background:var(--card);border:1px solid var(--line);border-radius:8px;padding:12px 16px}}
</style></head><body><main>
<h1>Entra app governance report</h1>
<div class="muted">{_e(tenant)} · collected {data.collected_at:%Y-%m-%d %H:%M} UTC · {len(inventory)} apps reviewed · Microsoft first-party apps excluded</div>
{signin_note}
<div class="cards">{cards}</div>
<div class="explain"><strong>Reading this report.</strong> An <em>app registration</em> is an app's definition and exists only in the tenant that built it.
An <em>enterprise app</em> (service principal) is the app's identity in this tenant: it's what permissions are granted to and what signs in.
Third-party SaaS apps appear here only as enterprise apps.</div>
<h2>Findings ({len(findings)})</h2>
<table id="findings"><thead><tr><th>Severity</th><th>Check</th><th>App</th><th>Finding</th><th>Recommendation</th></tr></thead><tbody>{finding_rows}</tbody></table>
<h2>Inventory</h2>
<table><thead><tr><th>App</th><th>Type</th><th>Publisher</th><th>Owners</th><th>Application permissions</th><th>Tenant-wide delegated</th><th>Next expiry</th><th>Last sign-in</th><th>Findings</th></tr></thead><tbody>{inv_rows}</tbody></table>
</main>
<script>
document.querySelectorAll('.card').forEach(c=>c.addEventListener('click',()=>{{
  const on=!c.classList.contains('active');document.querySelectorAll('.card').forEach(x=>x.classList.remove('active'));
  if(on)c.classList.add('active');
  document.querySelectorAll('#findings tbody tr').forEach(r=>{{r.style.display=(!on||r.dataset.sev===c.dataset.sev)?'':'none'}});
}}));
</script></body></html>
"""
