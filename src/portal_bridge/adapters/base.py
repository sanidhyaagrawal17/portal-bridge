"""Provider/Adapter base contract with fail-closed endpoint verification.

Core principles enforced here:
  1. Never fabricate or stub responses for portal endpoints whose live contract
     has not been captured and verified (`PENDING_CAPTURE` -> HTTP 501).
  2. Never silently execute irreversible actions (`irreversible=True`) against
     unverified endpoints.
  3. Surface HTTP 403 / WAF / missing-header diagnostics explicitly instead of
     masking failures.
  4. Support an explicit human-in-the-loop `challenge_provider` callback for
     interactive challenges (tested on offline sandbox fixtures only).
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass
from enum import Enum
from typing import Any, Callable


class EndpointStatus(str, Enum):
    VERIFIED = "verified"
    PENDING_CAPTURE = "pending_capture"


@dataclass(frozen=True)
class EndpointSpec:
    name: str
    method: str
    path: str
    status: EndpointStatus
    irreversible: bool = False
    notes: str = ""


class PortalBridgeError(Exception):
    """Base error with an explicit HTTP status code for API Gateway responses."""

    status_code: int = 500
    error_code: str = "portal_error"

    def __init__(self, message: str, *, details: dict[str, Any] | None = None) -> None:
        super().__init__(message)
        self.message = message
        self.details = details or {}


class PendingCaptureError(PortalBridgeError):
    """Raised when an endpoint contract is unverified and must not be fabricated."""

    status_code = 501
    error_code = "pending_capture"


class PortalAuthError(PortalBridgeError):
    """Raised when login, CSRF extraction, or session verification fails."""

    status_code = 401
    error_code = "portal_auth_failed"


class PortalBlockedError(PortalBridgeError):
    """Raised when an upstream portal rejects a request with 403 / WAF / rate-limit."""

    status_code = 502
    error_code = "portal_blocked"


class ChallengeRequiredError(PortalBridgeError):
    """Raised when a portal presents a challenge and no human-in-the-loop hook is attached."""

    status_code = 428
    error_code = "challenge_required"


def classify_http_failure(
    status_code: int,
    headers: dict[str, str],
    body_snippet: str = "",
) -> dict[str, Any]:
    """Diagnose why an upstream portal rejected an HTTP request."""
    norm_headers = {k.lower(): str(v) for k, v in headers.items()}
    server = norm_headers.get("server", "").lower()
    body_low = body_snippet[:1500].lower()

    if status_code == 429:
        return {
            "category": "rate_limited",
            "upstream_status": status_code,
            "retry_after": norm_headers.get("retry-after"),
            "recommended_action": "Respect Retry-After header and back off.",
        }

    if status_code == 403:
        if any(marker in server for marker in ("cloudflare", "akamai", "cloudfront")) or any(
            marker in body_low for marker in ("access denied", "cf-ray", "waf", "captcha", "bot")
        ):
            return {
                "category": "waf_or_bot_gate",
                "upstream_status": status_code,
                "server": norm_headers.get("server", "unknown"),
                "recommended_action": "Do not retry blindly; verify allowed headers/origin or require human-in-the-loop session capture.",
            }
        return {
            "category": "missing_header_or_csrf",
            "upstream_status": status_code,
            "recommended_action": "Verify Referer, Origin, User-Agent, session cookie, and fresh CSRF token from preceding GET.",
        }

    if status_code in (401, 302):
        return {
            "category": "session_expired_or_unauthenticated",
            "upstream_status": status_code,
            "location": norm_headers.get("location"),
            "recommended_action": "Re-authenticate and refresh persisted session cookies.",
        }

    return {
        "category": "upstream_http_error",
        "upstream_status": status_code,
        "recommended_action": "Inspect upstream response status and capture fresh HAR trace.",
    }


class BasePortalAdapter(ABC):
    """Shared contract for all portal integrations (sandbox or live mode)."""

    portal_name: str = "base"

    def __init__(
        self,
        *,
        mode: str = "sandbox",
        timeout: tuple[float, float] = (5.0, 15.0),
        challenge_provider: Callable[[dict[str, Any]], str] | None = None,
    ) -> None:
        if mode not in ("sandbox", "live"):
            raise ValueError(f"Unsupported mode: {mode!r}. Expected 'sandbox' or 'live'.")
        self.mode = mode
        self.timeout = timeout
        self.challenge_provider = challenge_provider

    @abstractmethod
    def endpoints(self) -> dict[str, EndpointSpec]:
        """Return the adapter's declared endpoints and their verification status."""

    def require_verified_endpoint(self, endpoint_name: str) -> EndpointSpec:
        """Fail closed (HTTP 501) if an endpoint is not explicitly VERIFIED."""
        spec = self.endpoints().get(endpoint_name)
        if spec is None:
            raise PendingCaptureError(
                f"Endpoint '{endpoint_name}' is not registered for portal '{self.portal_name}'.",
                details={"portal": self.portal_name, "endpoint": endpoint_name, "status": "unknown"},
            )
        if spec.status != EndpointStatus.VERIFIED:
            raise PendingCaptureError(
                f"Endpoint '{endpoint_name}' ({spec.method} {spec.path}) is marked "
                f"'{spec.status.value}' and cannot be executed or fabricated.",
                details={
                    "portal": self.portal_name,
                    "endpoint": endpoint_name,
                    "method": spec.method,
                    "path": spec.path,
                    "status": spec.status.value,
                    "irreversible": spec.irreversible,
                    "notes": spec.notes,
                },
            )
        return spec

    def resolve_challenge(self, challenge_meta: dict[str, Any]) -> str:
        """Delegate interactive portal challenges to an explicit human-in-the-loop hook."""
        if self.challenge_provider is None:
            raise ChallengeRequiredError(
                "Portal presented an interactive challenge; human-in-the-loop provider is required.",
                details={"portal": self.portal_name, "challenge": challenge_meta},
            )
        token = self.challenge_provider(challenge_meta)
        if not token or not str(token).strip():
            raise ChallengeRequiredError(
                "Human-in-the-loop challenge provider returned an empty response.",
                details={"portal": self.portal_name},
            )
        return str(token).strip()

    @abstractmethod
    def login(self, username: str, password: str) -> dict[str, str]:
        """Authenticate and return session cookies for stateless persistence."""

    @abstractmethod
    def fetch_records(self, cookies: dict[str, str]) -> list[dict[str, Any]]:
        """Fetch structured records using previously persisted session cookies."""

    def submit_filing(self, cookies: dict[str, str], payload: dict[str, Any]) -> dict[str, Any]:
        """Submit an irreversible filing — fails closed until contract is VERIFIED."""
        self.require_verified_endpoint("submit_filing")
        raise PendingCaptureError("Irreversible filing execution requires an explicit verified implementation.")
