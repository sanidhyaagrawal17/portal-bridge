"""Concrete adapter for quotes.toscrape.com (legal public CSRF + cookie login sandbox).

Demonstrates:
  - Multi-step auth replay with requests.Session():
      1. GET /login -> extract hidden csrf_token via BeautifulSoup
      2. POST /login -> submit credentials + csrf_token + Referer/Origin/User-Agent
      3. Verify authenticated session cookie and return cookies for DynamoDB storage
  - Config-driven sandbox mode using saved offline HTML fixtures (zero network calls)
  - Explicit fail-closed `submit_filing` endpoint registered as PENDING_CAPTURE (HTTP 501)
"""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Any, Callable
from urllib.parse import urljoin

import requests
from bs4 import BeautifulSoup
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

BASE_URL = "https://quotes.toscrape.com"
DEFAULT_USER_AGENT = "portal-bridge/0.1 (+https://github.com/sanidhyaagrawal17/portal-bridge)"


def _default_fixtures_dir() -> Path:
    # Works both from repo checkout (<repo>/fixtures) and packaged Lambda bundle (<root>/fixtures)
    candidates = [
        Path(__file__).resolve().parents[3] / "fixtures",
        Path(__file__).resolve().parents[2] / "fixtures",
        Path.cwd() / "fixtures",
    ]
    for path in candidates:
        if path.exists():
            return path
    return candidates[0]


def extract_csrf_token(html: str) -> str:
    """Extract hidden CSRF token from login form HTML using BeautifulSoup."""
    soup = BeautifulSoup(html, "html.parser")
    token_input = soup.find("input", attrs={"name": "csrf_token"})
    if not token_input or not token_input.get("value"):
        raise PortalAuthError("Missing hidden 'csrf_token' input in login page HTML.")
    return str(token_input["value"])


def parse_quotes_html(html: str) -> tuple[bool, list[dict[str, Any]], str | None]:
    """Parse authenticated indicator, structured quote records, and next-page href from HTML."""
    soup = BeautifulSoup(html, "html.parser")
    is_authenticated = soup.find("a", href="/logout") is not None

    records: list[dict[str, Any]] = []
    for block in soup.select("div.quote"):
        text_el = block.select_one("span.text")
        author_el = block.select_one("small.author")
        tag_els = block.select("div.tags a.tag")
        if not text_el or not author_el:
            continue
        records.append(
            {
                "text": text_el.get_text(strip=True),
                "author": author_el.get_text(strip=True),
                "tags": [t.get_text(strip=True) for t in tag_els],
            }
        )
    next_link = soup.select_one("li.next a[href]")
    next_href = str(next_link["href"]) if next_link else None
    return is_authenticated, records, next_href


class QuotesPortalAdapter(BasePortalAdapter):
    """Multi-step CSRF + cookie portal adapter with sandbox and live modes."""

    portal_name = "quotes_portal"

    def __init__(
        self,
        *,
        mode: str = "sandbox",
        base_url: str = BASE_URL,
        timeout: tuple[float, float] = (5.0, 15.0),
        fixtures_dir: Path | None = None,
        session_factory: Callable[[], requests.Session] | None = None,
        challenge_provider: Callable[[dict[str, Any]], str] | None = None,
    ) -> None:
        super().__init__(mode=mode, timeout=timeout, challenge_provider=challenge_provider)
        self.base_url = base_url.rstrip("/")
        self.fixtures_dir = fixtures_dir or _default_fixtures_dir()
        self._session_factory = session_factory or requests.Session
        self._logger = get_logger("portal_bridge.adapters.quotes")

    def endpoints(self) -> dict[str, EndpointSpec]:
        return {
            "login": EndpointSpec(
                name="login",
                method="POST",
                path="/login",
                status=EndpointStatus.VERIFIED,
                irreversible=False,
                notes="Verified via DevTools/HAR capture: GET /login -> csrf_token -> POST /login.",
            ),
            "fetch_records": EndpointSpec(
                name="fetch_records",
                method="GET",
                path="/",
                status=EndpointStatus.VERIFIED,
                irreversible=False,
                notes="Verified authenticated HTML response containing /logout link and div.quote nodes.",
            ),
            "submit_filing": EndpointSpec(
                name="submit_filing",
                method="POST",
                path="/api/v1/filings/submit",
                status=EndpointStatus.PENDING_CAPTURE,
                irreversible=True,
                notes="Live response schema has not been captured; irreversible write refused (HTTP 501).",
            ),
        }

    def _build_session(self, cookies: dict[str, str] | None = None) -> requests.Session:
        session = self._session_factory()
        # Safe GET-only exponential backoff for transient 502/503/504 errors;
        # NEVER blindly retry non-idempotent POST requests.
        retry = Retry(
            total=2,
            backoff_factor=0.3,
            status_forcelist=(502, 503, 504),
            allowed_methods=frozenset({"GET"}),
        )
        http_adapter = HTTPAdapter(max_retries=retry)
        if hasattr(session, "mount"):
            session.mount("https://", http_adapter)
            session.mount("http://", http_adapter)
        session.headers.update(
            {
                "User-Agent": DEFAULT_USER_AGENT,
                "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
                "Accept-Language": "en-US,en;q=0.9",
            }
        )
        if cookies:
            session.cookies.update(cookies)
        return session

    def login(self, username: str, password: str, *, require_sandbox_challenge: bool = False) -> dict[str, str]:
        """Replay GET /login -> CSRF extraction -> POST /login and return session cookies."""
        self.require_verified_endpoint("login")
        if not username or not password:
            raise PortalAuthError("Username and password must be non-empty.")

        if self.mode == "sandbox":
            login_html = (self.fixtures_dir / "quotes_login.html").read_text(encoding="utf-8")
            csrf_token = extract_csrf_token(login_html)
            if require_sandbox_challenge:
                self.resolve_challenge({"type": "sandbox_otp", "portal": self.portal_name})
            log_event(
                self._logger,
                logging.INFO,
                "Sandbox login completed",
                portal=self.portal_name,
                username=username,
                password=password,  # Intentionally passed to prove safe_logging redacts it
                csrf_token=csrf_token,  # Redacted automatically by safe_logging
            )
            return {"session": "sandbox-verified-cookie", "csrf_verified": "1"}

        # Live replay against quotes.toscrape.com/login
        session = self._build_session()
        login_url = f"{self.base_url}/login"

        get_resp = session.get(login_url, timeout=self.timeout)
        if get_resp.status_code >= 400:
            diag = classify_http_failure(get_resp.status_code, dict(get_resp.headers), get_resp.text)
            raise PortalBlockedError(f"GET /login failed with HTTP {get_resp.status_code}", details=diag)

        csrf_token = extract_csrf_token(get_resp.text)

        post_headers = {
            "Origin": self.base_url,
            "Referer": login_url,
            "Content-Type": "application/x-www-form-urlencoded",
        }
        post_resp = session.post(
            login_url,
            data={
                "csrf_token": csrf_token,
                "username": username,
                "password": password,
            },
            headers=post_headers,
            timeout=self.timeout,
            allow_redirects=True,
        )
        if post_resp.status_code in (403, 429):
            diag = classify_http_failure(post_resp.status_code, dict(post_resp.headers), post_resp.text)
            raise PortalBlockedError(f"POST /login rejected with HTTP {post_resp.status_code}", details=diag)

        is_auth, _, _ = parse_quotes_html(post_resp.text)
        cookies = session.cookies.get_dict()
        if not is_auth or not cookies:
            raise PortalAuthError("Login replay did not establish an authenticated portal session.")

        log_event(
            self._logger,
            logging.INFO,
            "Live portal login succeeded",
            portal=self.portal_name,
            username=username,
            password=password,  # Automatically redacted
            cookies=cookies,  # Automatically redacted
            csrf_token=csrf_token,  # Automatically redacted
            cookie_count=len(cookies),
        )
        return cookies

    def fetch_records(self, cookies: dict[str, str], *, max_pages: int = 1) -> list[dict[str, Any]]:
        """Fetch and parse paginated records (bounded by max_pages <= 5) using persisted cookies."""
        self.require_verified_endpoint("fetch_records")
        if not cookies:
            raise PortalAuthError("Missing session cookies; authenticate via POST /sessions/login first.")

        bounded_pages = max(1, min(int(max_pages), 5))
        if self.mode == "sandbox":
            page_html = (self.fixtures_dir / "quotes_page.html").read_text(encoding="utf-8")
            is_auth, records, _ = parse_quotes_html(page_html)
            if not is_auth:
                raise PortalAuthError("Sandbox fixture did not show an authenticated session.")
            return records

        session = self._build_session(cookies=cookies)
        all_records: list[dict[str, Any]] = []
        next_url: str | None = f"{self.base_url}/"
        referer = f"{self.base_url}/login"

        for _ in range(bounded_pages):
            if not next_url:
                break
            resp = session.get(next_url, headers={"Referer": referer}, timeout=self.timeout)
            if resp.status_code in (401, 403, 429):
                diag = classify_http_failure(resp.status_code, dict(resp.headers), resp.text)
                raise PortalBlockedError(f"GET {next_url} rejected with HTTP {resp.status_code}", details=diag)

            is_auth, page_records, next_href = parse_quotes_html(resp.text)
            if not is_auth:
                raise PortalAuthError("Session cookie expired or unauthenticated; re-login required.")
            all_records.extend(page_records)
            referer = next_url
            next_url = urljoin(f"{self.base_url}/", next_href) if next_href else None

        return all_records
