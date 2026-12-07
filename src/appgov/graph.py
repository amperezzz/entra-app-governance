"""Minimal Microsoft Graph client: token handling, paging and throttling.

Kept deliberately small (requests + azure-identity) so every Graph call is
visible and easy to explain, rather than hidden behind an SDK.
"""

from __future__ import annotations

import logging
import time
from typing import Any

import requests

log = logging.getLogger(__name__)

GRAPH_SCOPE = "https://graph.microsoft.com/.default"
GRAPH_ROOT = "https://graph.microsoft.com"


class GraphError(Exception):
    def __init__(self, status: int, message: str, path: str):
        super().__init__(f"Graph {status} on {path}: {message}")
        self.status = status
        self.path = path


class GraphClient:
    def __init__(self, credential: Any, session: requests.Session | None = None, max_retries: int = 5):
        self._credential = credential
        self._session = session or requests.Session()
        self._max_retries = max_retries
        self._token: str | None = None
        self._token_expires = 0.0

    # -- auth -----------------------------------------------------------------
    def _headers(self) -> dict[str, str]:
        # Refresh five minutes before expiry.
        if self._token is None or time.time() > self._token_expires - 300:
            token = self._credential.get_token(GRAPH_SCOPE)
            self._token, self._token_expires = token.token, token.expires_on
        return {
            "Authorization": f"Bearer {self._token}",
            "ConsistencyLevel": "eventual",
        }

    # -- requests -------------------------------------------------------------
    def _request(self, url: str, params: dict | None = None) -> dict:
        for attempt in range(self._max_retries + 1):
            resp = self._session.get(url, headers=self._headers(), params=params, timeout=60)
            if resp.status_code in (429, 503, 504) and attempt < self._max_retries:
                wait = int(resp.headers.get("Retry-After", 2**attempt))
                log.warning("Throttled (%s) on %s, retrying in %ss", resp.status_code, url, wait)
                time.sleep(wait)
                continue
            if resp.status_code >= 400:
                try:
                    message = resp.json().get("error", {}).get("message", resp.text)
                except ValueError:
                    message = resp.text
                raise GraphError(resp.status_code, message, url)
            return resp.json()
        raise GraphError(429, "retries exhausted", url)  # pragma: no cover

    def get(self, path: str, params: dict | None = None, version: str = "v1.0") -> dict:
        return self._request(f"{GRAPH_ROOT}/{version}/{path.lstrip('/')}", params)

    def get_all(self, path: str, params: dict | None = None, version: str = "v1.0") -> list[dict]:
        """GET a collection and follow @odata.nextLink until exhausted."""
        items: list[dict] = []
        data = self.get(path, params, version)
        items.extend(data.get("value", []))
        while next_link := data.get("@odata.nextLink"):
            # nextLink already carries the query string.
            data = self._request(next_link)
            items.extend(data.get("value", []))
        return items
