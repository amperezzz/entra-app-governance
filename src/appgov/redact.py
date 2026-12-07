"""Redaction for reports that will be shared or committed.

GUIDs (tenant, app and object IDs) and email-style names (UPNs) become short,
stable placeholders, so the same ID maps to the same token throughout a report
and findings can still be cross-referenced.
"""

from __future__ import annotations

import hashlib
import re

GUID_RE = re.compile(r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b")
UPN_RE = re.compile(r"\b[A-Za-z0-9._%+'-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")


def _token(prefix: str, value: str, salt: str) -> str:
    digest = hashlib.sha256(f"{salt}:{value.lower()}".encode()).hexdigest()[:8]
    return f"{prefix}-{digest}"


class Redactor:
    def __init__(self, enabled: bool, salt: str = "appgov"):
        self.enabled = enabled
        self.salt = salt

    def text(self, value: str) -> str:
        if not self.enabled or not value:
            return value
        value = GUID_RE.sub(lambda m: _token("id", m.group(0), self.salt), value)
        return UPN_RE.sub(lambda m: _token("user", m.group(0), self.salt) + "@redacted", value)

    def row(self, row: dict) -> dict:
        return {k: self.text(v) if isinstance(v, str) else v for k, v in row.items()}
