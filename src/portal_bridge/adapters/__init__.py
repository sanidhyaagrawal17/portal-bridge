"""Portal adapter registry and implementations."""

from .base import (
    BasePortalAdapter,
    ChallengeRequiredError,
    EndpointSpec,
    EndpointStatus,
    PendingCaptureError,
    PortalAuthError,
    PortalBlockedError,
    PortalBridgeError,
    classify_http_failure,
)
from .quotes_portal import QuotesPortalAdapter

__all__ = [
    "BasePortalAdapter",
    "ChallengeRequiredError",
    "EndpointSpec",
    "EndpointStatus",
    "PendingCaptureError",
    "PortalAuthError",
    "PortalBlockedError",
    "PortalBridgeError",
    "QuotesPortalAdapter",
    "classify_http_failure",
]
