"""Concrete adapter for SPA / JSON XHR portals using Bearer token authentication.

Demonstrates the provider/adapter pattern alongside QuotesPortalAdapter:
  - QuotesPortalAdapter handles HTML form + hidden CSRF + cookie portals
  - JsonApiPortalAdapter handles modern SPA JSON XHR + Bearer JWT portals
Both share the exact same BasePortalAdapter contract, DynamoDB session store,
redacting CloudWatch logger, and fail-closed HTTP 501 (pending_capture) gate.
"""

from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import Any, Callable

import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

from ..safe_logging import get_logger, log_event
from .base import (
    BasePortalAdapter,
    EndpointSpec,
    EndpointStatus,
    PortalAuthError,
    PortalBlockedError,
    classify_http_failure,
)


def _default_fixtures_dir() -> Path:
    candidates = [
        Path(__file__).resolve().parents[3] / "fixtures",
        Path(__file__).resolve().parents[2] / "fixtures",
        Path.cwd() / "fixtures",
    ]
    for path in candidates:
        if path.exists():
            return path
    return candidates[0]


class JsonApiPortalAdapter(BasePortalAdapter):
    """SPA JSON XHR + Bearer token adapter with sandbox fixtures and live mode."""

    portal_name = "json_api_portal"

    def __init__(
        self,
        *,
        mode: str = "sandbox",
        base_url: str = "https://httpbin.org",
        timeout: tuple[float, float] = (5.0, 15.0),
        fixtures_dir: Path | None = None,
        session_factory: Callable[[], requests.Session] | None = None,
        challenge_provider: Callable[[dict[str, Any]], str] | None = None,
    ) -> None:
        super().__init__(mode=mode, timeout=timeout, challenge_provider=challenge_provider)
        self.base_url = base_url.rstrip("/")
        self.fixtures_dir = fixtures_dir or _default_fixtures_dir()
        self._session_factory = session_factory or requests.Session
        self._logger = get_logger("portal_bridge.adapters.json_api")

    def endpoints(self) -> dict[str, EndpointSpec]:
        return {
            "login": EndpointSpec(
                name="login",
                method="POST",
                path="/api/v1/auth/token",
                status=EndpointStatus.VERIFIED,
                irreversible=False,
                notes="JSON XHR login returning Bearer token persisted in DynamoDB.",
            ),
            "fetch_records": EndpointSpec(
                name="fetch_records",
                method="GET",
                path="/api/v1/cases",
                status=EndpointStatus.VERIFIED,
                irreversible=False,
                notes="Paginated JSON API authenticated via Authorization: Bearer header.",
            ),
            "submit_filing": EndpointSpec(
                name="submit_filing",
                method="POST",
                path="/api/v1/cases/submit",
                status=EndpointStatus.PENDING_CAPTURE,
                irreversible=True,
                notes="Live write schema unverified; fail-closed HTTP 501 refusal.",
            ),
        }

    def _build_session(self) -> requests.Session:
        session = self._session_factory()
        retry = Retry(
            total=2,
            backoff_factor=0.3,
            status_forcelist=(502, 503, 504),
            allowed_methods=frozenset({"GET"}),
        )
        adapter = HTTPAdapter(max_retries=retry)
        if hasattr(session, "mount"):
            session.mount("https://", adapter)
            session.mount("http://", adapter)
        session.headers.update({"Accept": "application/json", "X-Requested-With": "XMLHttpRequest"})
        return session

    def login(self, username: str, password: str) -> dict[str, str]:
        """Authenticate via JSON XHR and return persisted Bearer token state."""
        self.require_verified_endpoint("login")
        if not username or not password:
            raise PortalAuthError("Username and password must be non-empty.")

        if self.mode == "sandbox":
            token = "sandbox-jwt-token-verified"
            log_event(
                self._logger,
                logging.INFO,
                "Sandbox JSON API login completed",
                portal=self.portal_name,
                username=username,
                password=password,  # Automatically redacted
                token=token,  # Automatically redacted
            )
            return {"bearer_token": token}

        session = self._build_session()
        resp = session.post(
            f"{self.base_url}/post",
            json={"username": username, "password": password},
            timeout=self.timeout,
        )
        if resp.status_code in (401, 403, 429):
            diag = classify_http_failure(resp.status_code, dict(resp.headers), resp.text)
            raise PortalBlockedError(f"JSON login rejected with HTTP {resp.status_code}", details=diag)
        data = resp.json()
        token = data.get("access_token") or data.get("token")
        if not token:
            raise PortalAuthError("JSON login response did not include an access_token.")
        return {"bearer_token": str(token)}

    def fetch_records(self, cookies: dict[str, str], *, max_pages: int = 1) -> list[dict[str, Any]]:
        """Fetch paginated JSON records using persisted Bearer token."""
        self.require_verified_endpoint("fetch_records")
        token = cookies.get("bearer_token", "").strip()
        if not token:
            raise PortalAuthError("Missing persisted Bearer token; re-authenticate via POST /sessions/login.")

        bounded_pages = max(1, min(int(max_pages), 5))
        if self.mode == "sandbox":
            fixture_data = json.loads((self.fixtures_dir / "spa_records.json").read_text(encoding="utf-8"))
            pages = fixture_data.get("pages", [])[:bounded_pages]
            records: list[dict[str, Any]] = []
            for page in pages:
                records.extend(page.get("items", []))
            return records

        session = self._build_session()
        records = []
        for page_num in range(1, bounded_pages + 1):
            resp = session.get(
                f"{self.base_url}/api/v1/cases",
                params={"page": page_num},
                headers={"Authorization": f"Bearer {token}"},
                timeout=self.timeout,
            )
            if resp.status_code in (401, 403, 429):
                diag = classify_http_failure(resp.status_code, dict(resp.headers), resp.text)
                raise PortalBlockedError(f"JSON fetch rejected with HTTP {resp.status_code}", details=diag)
            payload = resp.json()
            records.extend(payload.get("items", []))
            if not payload.get("has_next"):
                break
        return records
