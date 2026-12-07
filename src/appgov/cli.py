"""Command-line entry point: entra-app-governance."""

from __future__ import annotations

import argparse
import logging
import sys
from datetime import datetime, timezone
from pathlib import Path

from .checks import Settings, run_checks
from .model import build_records
from .permissions import SEVERITY_ORDER, severity_rank
from .redact import Redactor
from .report import write_reports


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(
        prog="entra-app-governance",
        description="Inventory Entra ID app registrations and enterprise apps and flag risky permissions, credentials and configuration.",
    )
    p.add_argument("-o", "--output-dir", default="reports", type=Path, help="where to write reports (default: reports/)")
    p.add_argument("--demo", action="store_true", help="use built-in sample data instead of a real tenant")
    p.add_argument("--redact", action="store_true", help="replace IDs and UPNs with stable placeholders (use before sharing)")
    p.add_argument("--expiry-days", type=int, default=30, help="warn about credentials expiring within N days (default 30)")
    p.add_argument("--max-secret-days", type=int, default=180, help="flag secrets valid longer than N days (default 180)")
    p.add_argument("--stale-days", type=int, default=90, help="flag apps with permissions but no sign-in for N days (default 90)")
    p.add_argument("--no-signins", action="store_true", help="skip sign-in activity (no AuditLog.Read.All or no P1)")
    p.add_argument("--include-microsoft", action="store_true", help="include Microsoft first-party apps")
    p.add_argument(
        "--fail-on",
        choices=["critical", "high", "medium", "low", "none"],
        default="none",
        help="exit with code 2 if any finding is at or above this severity (for CI)",
    )
    p.add_argument("-v", "--verbose", action="store_true")
    return p.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    logging.basicConfig(level=logging.DEBUG if args.verbose else logging.INFO, format="%(levelname)s %(message)s")
    now = datetime.now(timezone.utc)

    if args.demo:
        from .sample import sample_tenant

        data = sample_tenant(now)
    else:
        # DefaultAzureCredential tries, in order: environment variables
        # (client secret or certificate), workload identity (GitHub OIDC via
        # azure/login), managed identity, then the Azure CLI login.
        from azure.identity import DefaultAzureCredential

        from .collect import collect
        from .graph import GraphClient

        client = GraphClient(DefaultAzureCredential(exclude_interactive_browser_credential=True))
        data = collect(client, include_signins=not args.no_signins, include_microsoft=args.include_microsoft)

    records = build_records(data, include_microsoft=args.include_microsoft)
    settings = Settings(
        now=now,
        expiry_warning_days=args.expiry_days,
        max_secret_lifetime_days=args.max_secret_days,
        stale_days=args.stale_days,
        signins_available=data.signins_available,
    )
    findings = run_checks(records, settings)
    paths = write_reports(args.output_dir, data, records, findings, Redactor(args.redact))

    counts = {s: sum(f.severity == s for f in findings) for s in SEVERITY_ORDER}
    print(f"\n{len(records)} apps reviewed, {len(findings)} findings: " + ", ".join(f"{n} {s}" for s, n in counts.items() if n))
    for name, path in paths.items():
        print(f"  {name:<14} {path}")

    if args.fail_on != "none" and any(severity_rank(f.severity) <= severity_rank(args.fail_on) for f in findings):
        print(f"\nFailing: findings at or above '{args.fail_on}'.", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
