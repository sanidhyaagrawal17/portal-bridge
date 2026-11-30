"""AWS Lambda entrypoint for API Gateway HTTP API (v2) proxy integration.

Design invariants:
  - Zero cross-request state in module globals: portal session cookies live in
    DynamoDB (with TTL), never in Python dicts across invocations.
  - Zero secret leakage in CloudWatch Logs: all logging routes through safe_logging.
  - Explicit HTTP status codes: 200 (ok), 400 (bad input), 401 (auth/expired),
    404 (unknown route), 413 (Lambda >6 MB PDF limit), 501 (pending_capture refusal).
"""

from __future__ import annotations

import base64
import json
import logging
import secrets
import time
from typing import Any

from .adapters import ADAPTER_REGISTRY, BasePortalAdapter, PortalAuthError, PortalBridgeError, get_adapter
from .config import AppConfig, get_secret_param, load_config
from .parsers import decode_pdf_payload, parse_filing_pdf
from .safe_logging import get_logger, log_event
from .session_store import DynamoDBSessionStore, InMemorySessionStore, PortalSessionRecord, SessionStore

LOGGER = get_logger("portal_bridge.lambda")


def _json_response(status_code: int, payload: dict[str, Any]) -> dict[str, Any]:
    return {
        "statusCode": status_code,
        "headers": {"Content-Type": "application/json"},
        "body": json.dumps(payload, ensure_ascii=False),
    }


def _parse_json_body(event: dict[str, Any]) -> dict[str, Any]:
    raw_body = event.get("body")
    if not raw_body:
        return {}
    if event.get("isBase64Encoded"):
        raw_body = base64.b64decode(raw_body).decode("utf-8")
    try:
        parsed = json.loads(raw_body)
    except json.JSONDecodeError as exc:
        raise ValueError("Request body must be valid JSON.") from exc
    if not isinstance(parsed, dict):
        raise ValueError("Request JSON body must be an object.")
    return parsed


def _extract_route(event: dict[str, Any]) -> tuple[str, str]:
    """Support both API Gateway HTTP API (v2) and REST API (v1) proxy events."""
    http_ctx = event.get("requestContext", {}).get("http")
    if http_ctx:
        method = str(http_ctx.get("method", "GET")).upper()
        path = str(event.get("rawPath") or http_ctx.get("path") or "/")
        return method, path
    method = str(event.get("httpMethod", "GET")).upper()
    path = str(event.get("path", "/"))
    return method, path


def _default_store(cfg: AppConfig) -> SessionStore:
    if cfg.session_table_name:
        return DynamoDBSessionStore(table_name=cfg.session_table_name, region_name=cfg.aws_region)
    return InMemorySessionStore()


def handle_request(
    event: dict[str, Any],
    context: Any = None,
    *,
    config: AppConfig | None = None,
    store: SessionStore | None = None,
    adapter: BasePortalAdapter | None = None,
) -> dict[str, Any]:
    """Core request router with dependency injection for offline unit tests."""
    cfg = config or load_config()
    session_store = store or _default_store(cfg)
    method, path = _extract_route(event)
    query = event.get("queryStringParameters") or {}

    # Allow per-request safe mode (?mode=sandbox|live) and adapter selection (?portal=...)
    requested_mode = str(query.get("mode", cfg.portal_mode)).strip().lower()
    active_mode = requested_mode if requested_mode in ("sandbox", "live") else cfg.portal_mode
    requested_portal = str(query.get("portal", "quotes_portal")).strip().lower() or "quotes_portal"

    request_id = getattr(context, "aws_request_id", "local")
    log_event(
        LOGGER,
        logging.INFO,
        "Incoming request",
        request_id=request_id,
        method=method,
        path=path,
        portal=requested_portal,
        mode=active_mode,
        headers=event.get("headers") or {},  # Automatically redacted by safe_logging
    )

    try:
        if method == "GET" and path == "/health":
            return _json_response(
                200,
                {
                    "status": "ok",
                    "service": "portal-bridge",
                    "mode": active_mode,
                    "region": cfg.aws_region,
                    "session_backend": type(session_store).__name__,
                    "registered_portals": sorted(ADAPTER_REGISTRY.keys()),
                },
            )

        portal = adapter or get_adapter(
            requested_portal,
            mode=active_mode,
            timeout=(cfg.request_connect_timeout_s, cfg.request_read_timeout_s),
        )

        if method == "POST" and path == "/sessions/login":
            body = _parse_json_body(event)
            username = body.get("username") or get_secret_param(
                f"{cfg.ssm_prefix}/demo_username",
                env_fallback="PORTAL_DEMO_USERNAME",
                region_name=cfg.aws_region,
                default="demo-user",
            )
            password = body.get("password") or get_secret_param(
                f"{cfg.ssm_prefix}/demo_password",
                env_fallback="PORTAL_DEMO_PASSWORD",
                region_name=cfg.aws_region,
                default="demo-pass",
            )
            cookies = portal.login(username=str(username), password=str(password))
            session_key = f"sess_{secrets.token_hex(12)}"
            expires_at = int(time.time()) + cfg.session_ttl_seconds
            session_store.save(
                PortalSessionRecord(
                    session_key=session_key,
                    portal=portal.portal_name,
                    cookies=cookies,
                    username=str(username),
                    expires_at=expires_at,
                    mode=portal.mode,
                )
            )
            log_event(
                LOGGER,
                logging.INFO,
                "Session persisted",
                request_id=request_id,
                portal=portal.portal_name,
                mode=portal.mode,
                session_key=session_key,
                password=password,  # Proves redaction in CloudWatch Logs
            )
            return _json_response(
                200,
                {
                    "session_key": session_key,
                    "portal": portal.portal_name,
                    "mode": portal.mode,
                    "expires_at": expires_at,
                    "persisted_in": type(session_store).__name__,
                },
            )

        if method == "GET" and path == "/records":
            session_key = str(query.get("session_key", "")).strip()
            if not session_key:
                raise PortalAuthError("Missing required query parameter 'session_key'.")
            record = session_store.load(session_key)
            if record is None:
                raise PortalAuthError("Session not found or expired; call POST /sessions/login again.")
            max_pages = int(query.get("max_pages", "1"))
            # Respect the portal + mode recorded when the session was established
            record_adapter = adapter or get_adapter(
                record.portal,
                mode=record.mode,
                timeout=(cfg.request_connect_timeout_s, cfg.request_read_timeout_s),
            )
            records = record_adapter.fetch_records(record.cookies, max_pages=max_pages)
            return _json_response(
                200,
                {
                    "portal": record.portal,
                    "mode": record.mode,
                    "max_pages": max(1, min(max_pages, 5)),
                    "count": len(records),
                    "records": records,
                },
            )

        if method == "POST" and path == "/pdf/parse":
            body = _parse_json_body(event)
            pdf_bytes = decode_pdf_payload(base64_data=body.get("pdf_base64"))
            parsed = parse_filing_pdf(pdf_bytes)
            return _json_response(200, parsed)

        if method == "POST" and path == "/filings/submit":
            body = _parse_json_body(event)
            portal.submit_filing(cookies={}, payload=body)
            return _json_response(501, {"error": "pending_capture"})

        return _json_response(404, {"error": "not_found", "method": method, "path": path})

    except PortalBridgeError as exc:
        log_event(
            LOGGER,
            logging.WARNING,
            "Handled portal error",
            request_id=request_id,
            status_code=exc.status_code,
            error_code=exc.error_code,
            details=exc.details,
        )
        return _json_response(
            exc.status_code,
            {
                "error": exc.error_code,
                "message": exc.message,
                "details": exc.details,
            },
        )
    except ValueError as exc:
        return _json_response(400, {"error": "bad_request", "message": str(exc)})
    except Exception:
        LOGGER.exception("Unhandled exception in portal-bridge Lambda")
        return _json_response(500, {"error": "internal_server_error"})


def lambda_handler(event: dict[str, Any], context: Any) -> dict[str, Any]:
    """AWS Lambda entrypoint configured as `portal_bridge.lambda_handler.lambda_handler`."""
    return handle_request(event, context)
