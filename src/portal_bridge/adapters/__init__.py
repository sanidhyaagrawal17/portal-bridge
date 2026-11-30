"""Portal adapter registry and implementations."""

from __future__ import annotations

from typing import Any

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
from .json_api_portal import JsonApiPortalAdapter
from .quotes_portal import QuotesPortalAdapter

ADAPTER_REGISTRY: dict[str, type[BasePortalAdapter]] = {
    QuotesPortalAdapter.portal_name: QuotesPortalAdapter,
    JsonApiPortalAdapter.portal_name: JsonApiPortalAdapter,
}


def get_adapter(portal_name: str, **kwargs: Any) -> BasePortalAdapter:
    """Resolve and instantiate a registered portal adapter without branching in handlers."""
    cls = ADAPTER_REGISTRY.get(portal_name)
    if cls is None:
        supported = sorted(ADAPTER_REGISTRY.keys())
        raise ValueError(f"Unsupported portal '{portal_name}'. Registered portals: {supported}")
    return cls(**kwargs)


__all__ = [
    "ADAPTER_REGISTRY",
    "BasePortalAdapter",
    "ChallengeRequiredError",
    "EndpointSpec",
    "EndpointStatus",
    "JsonApiPortalAdapter",
    "PendingCaptureError",
    "PortalAuthError",
    "PortalBlockedError",
    "PortalBridgeError",
    "QuotesPortalAdapter",
    "classify_http_failure",
    "get_adapter",
]
