"""Runtime configuration loader with AWS SSM Parameter Store support.

Uses SSM Parameter Store Standard tier (free in AWS) with module-level caching
across warm Lambda invocations, while never logging retrieved secret values.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from typing import Any, Callable

DEFAULT_HTTP_TIMEOUT_S = (5.0, 15.0)  # (connect_timeout, read_timeout)
DEFAULT_SESSION_TTL_S = 1800  # 30 minutes
MAX_LAMBDA_SYNC_PAYLOAD_BYTES = 6 * 1024 * 1024  # 6 MB AWS Lambda sync limit


@dataclass(frozen=True)
class AppConfig:
    portal_mode: str = "sandbox"  # "sandbox" | "live"
    session_table_name: str = ""
    aws_region: str = "eu-north-1"
    ssm_prefix: str = "/portal-bridge"
    session_ttl_seconds: int = DEFAULT_SESSION_TTL_S
    request_connect_timeout_s: float = DEFAULT_HTTP_TIMEOUT_S[0]
    request_read_timeout_s: float = DEFAULT_HTTP_TIMEOUT_S[1]


_SSM_CACHE: dict[str, str] = {}


def load_config() -> AppConfig:
    """Load runtime config from environment variables with safe defaults."""
    mode = os.getenv("PORTAL_MODE", "sandbox").strip().lower()
    if mode not in ("sandbox", "live"):
        mode = "sandbox"
    return AppConfig(
        portal_mode=mode,
        session_table_name=os.getenv("SESSION_TABLE_NAME", "").strip(),
        aws_region=os.getenv("AWS_REGION", os.getenv("AWS_DEFAULT_REGION", "eu-north-1")).strip(),
        ssm_prefix=os.getenv("SSM_PREFIX", "/portal-bridge").rstrip("/"),
        session_ttl_seconds=int(os.getenv("SESSION_TTL_SECONDS", str(DEFAULT_SESSION_TTL_S))),
    )


def get_secret_param(
    name: str,
    *,
    env_fallback: str | None = None,
    ssm_client: Any | None = None,
    region_name: str = "eu-north-1",
    default: str | None = None,
    boto_factory: Callable[..., Any] | None = None,
) -> str:
    """Fetch a config/secret parameter from env, cache, or AWS SSM Parameter Store.

    Priority:
      1. Explicit environment variable (useful for local dev / CI).
      2. Warm-container in-memory cache (avoids repeated SSM API calls).
      3. AWS SSM Parameter Store (`WithDecryption=True`).
    """
    if env_fallback and os.getenv(env_fallback):
        return os.environ[env_fallback]

    if name in _SSM_CACHE:
        return _SSM_CACHE[name]

    if ssm_client is None:
        try:
            if boto_factory is not None:
                ssm_client = boto_factory("ssm", region_name=region_name)
            else:
                import boto3  # Imported lazily so offline tests need zero AWS creds

                ssm_client = boto3.client("ssm", region_name=region_name)
        except Exception:
            if default is not None:
                return default
            raise

    try:
        resp = ssm_client.get_parameter(Name=name, WithDecryption=True)
        value = resp["Parameter"]["Value"]
        _SSM_CACHE[name] = value
        return value
    except Exception:
        if default is not None:
            return default
        raise


def clear_ssm_cache() -> None:
    """Clear the cached SSM parameters (primarily for unit tests)."""
    _SSM_CACHE.clear()
