"""End-to-end API Gateway HTTP API (v2) Lambda handler tests."""

from __future__ import annotations

import base64
import json
import logging

import pymupdf

from portal_bridge.config import AppConfig
from portal_bridge.lambda_handler import handle_request
from portal_bridge.safe_logging import JsonRedactingFormatter
from portal_bridge.session_store import InMemorySessionStore


def _apigw_v2_event(
    method: str,
    path: str,
    *,
    body: dict | None = None,
    query: dict[str, str] | None = None,
    headers: dict[str, str] | None = None,
) -> dict:
    return {
        "version": "2.0",
        "rawPath": path,
        "queryStringParameters": query or {},
        "headers": headers or {},
        "requestContext": {"http": {"method": method, "path": path}},
        "body": json.dumps(body) if body is not None else None,
        "isBase64Encoded": False,
    }


def test_health_route():
    resp = handle_request(
        _apigw_v2_event("GET", "/health"),
        config=AppConfig(portal_mode="sandbox", aws_region="eu-north-1"),
        store=InMemorySessionStore(),
    )
    assert resp["statusCode"] == 200
    body = json.loads(resp["body"])
    assert body["status"] == "ok"
    assert body["region"] == "eu-north-1"
    assert body["mode"] == "sandbox"


def test_stateless_login_then_fetch_across_independent_invocations(caplog):
    # Shared external store simulates DynamoDB surviving across two separate Lambda containers
    shared_store = InMemorySessionStore()
    cfg = AppConfig(portal_mode="sandbox", aws_region="eu-north-1")

    with caplog.at_level(logging.INFO):
        login_resp = handle_request(
            _apigw_v2_event(
                "POST",
                "/sessions/login",
                body={"username": "sanidhya", "password": "DO_NOT_LOG_THIS_PASSWORD"},
                headers={"Authorization": "Bearer DO_NOT_LOG_THIS_TOKEN"},
            ),
            config=cfg,
            store=shared_store,
        )

    assert login_resp["statusCode"] == 200
    login_body = json.loads(login_resp["body"])
    session_key = login_body["session_key"]

    # Second completely independent Lambda call loads session cookies from store
    records_resp = handle_request(
        _apigw_v2_event("GET", "/records", query={"session_key": session_key}),
        config=cfg,
        store=shared_store,
    )
    assert records_resp["statusCode"] == 200
    records_body = json.loads(records_resp["body"])
    assert records_body["count"] == 2
    assert records_body["records"][0]["author"] == "Albert Einstein"

    # Zero secret leakage anywhere in formatted CloudWatch JSON logs
    formatter = JsonRedactingFormatter()
    all_logs = "\n".join(formatter.format(r) for r in caplog.records)
    assert "DO_NOT_LOG_THIS_PASSWORD" not in all_logs
    assert "DO_NOT_LOG_THIS_TOKEN" not in all_logs


def test_records_without_valid_session_returns_401():
    resp = handle_request(
        _apigw_v2_event("GET", "/records", query={"session_key": "sess_missing"}),
        config=AppConfig(portal_mode="sandbox"),
        store=InMemorySessionStore(),
    )
    assert resp["statusCode"] == 401
    assert json.loads(resp["body"])["error"] == "portal_auth_failed"


def test_filings_submit_refuses_unverified_irreversible_action_with_501():
    resp = handle_request(
        _apigw_v2_event("POST", "/filings/submit", body={"filing_id": "SRN-001"}),
        config=AppConfig(portal_mode="sandbox"),
        store=InMemorySessionStore(),
    )
    assert resp["statusCode"] == 501
    body = json.loads(resp["body"])
    assert body["error"] == "pending_capture"
    assert body["details"]["irreversible"] is True


def test_pdf_parse_route_extracts_fields():
    doc = pymupdf.open()
    page = doc.new_page()
    page.insert_text((72, 72), "Filing ID: SRN-9991\nStatus: FILED\nFiling Date: 2026-11-30\n")
    pdf_b64 = base64.b64encode(doc.tobytes()).decode("ascii")
    doc.close()

    resp = handle_request(
        _apigw_v2_event("POST", "/pdf/parse", body={"pdf_base64": pdf_b64}),
        config=AppConfig(portal_mode="sandbox"),
        store=InMemorySessionStore(),
    )
    assert resp["statusCode"] == 200
    body = json.loads(resp["body"])
    assert body["fields"]["filing_id"] == "SRN-9991"
    assert body["fields"]["status"] == "FILED"


def test_lambda_handler_routes_second_adapter_via_registry():
    shared_store = InMemorySessionStore()
    cfg = AppConfig(portal_mode="sandbox", aws_region="eu-north-1")

    login_resp = handle_request(
        _apigw_v2_event(
            "POST",
            "/sessions/login",
            query={"portal": "json_api_portal"},
            body={"username": "ops", "password": "secret"},
        ),
        config=cfg,
        store=shared_store,
    )
    assert login_resp["statusCode"] == 200
    session_key = json.loads(login_resp["body"])["session_key"]

    rec_resp = handle_request(
        _apigw_v2_event("GET", "/records", query={"session_key": session_key, "max_pages": "2"}),
        config=cfg,
        store=shared_store,
    )
    assert rec_resp["statusCode"] == 200
    rec_body = json.loads(rec_resp["body"])
    assert rec_body["portal"] == "json_api_portal"
    assert rec_body["count"] == 3


def test_lambda_handler_returns_400_for_unknown_portal():
    resp = handle_request(
        _apigw_v2_event("POST", "/sessions/login", query={"portal": "nonexistent"}, body={}),
        config=AppConfig(portal_mode="sandbox"),
        store=InMemorySessionStore(),
    )
    assert resp["statusCode"] == 400
    assert json.loads(resp["body"])["error"] == "bad_request"
