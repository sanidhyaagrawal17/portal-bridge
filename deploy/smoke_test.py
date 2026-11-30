"""Live end-to-end smoke test against the deployed AWS API Gateway + Lambda stack.

Verifies all 5 live HTTPS endpoints AND inspects real AWS CloudWatch Logs to
prove zero secrets leaked into logs.
"""

from __future__ import annotations

import base64
import json
import os
import sys
import time
from pathlib import Path

import boto3
import pymupdf
import requests

ROOT = Path(__file__).resolve().parents[1]
DEPLOY_META = ROOT / "build" / "last_deploy.json"
CANARY_SECRET = "CANARY_SECRET_DO_NOT_LEAK_98765"


def _make_live_test_pdf_b64() -> str:
    doc = pymupdf.open()
    page = doc.new_page()
    page.insert_text(
        (72, 72),
        "Filing ID: SRN-2026-LIVE01\n"
        "Case No: CNR-EUN1-0042\n"
        "Filing Date: 2026-11-30\n"
        "Applicant: Portal Bridge Smoke Test\n"
        "Status: ACCEPTED\n"
        "Fee Paid: INR 2,500.00\n",
        fontsize=11,
    )
    encoded = base64.b64encode(doc.tobytes()).decode("ascii")
    doc.close()
    return encoded


def main() -> None:
    if len(sys.argv) > 1:
        base_url = sys.argv[1].rstrip("/")
        region = os.getenv("AWS_REGION", "eu-north-1")
        log_group = "/aws/lambda/portal-bridge-api"
    else:
        meta = json.loads(DEPLOY_META.read_text(encoding="utf-8"))
        base_url = meta["api_endpoint"].rstrip("/")
        region = meta["region"]
        log_group = f"/aws/lambda/{meta['function_name']}"

    print(f"Smoke-testing live endpoint: {base_url} ({region})")

    # 1. Health
    r1 = requests.get(f"{base_url}/health", timeout=15)
    assert r1.status_code == 200, f"/health failed: {r1.status_code} {r1.text}"
    h = r1.json()
    assert h["status"] == "ok" and h["session_backend"] == "DynamoDBSessionStore", h
    print(f"  [PASS] GET /health -> {h}")

    # 2. Live multi-step CSRF login -> persisted to DynamoDB
    r2 = requests.post(
        f"{base_url}/sessions/login",
        json={"username": "smoke-user", "password": CANARY_SECRET},
        headers={"Authorization": f"Bearer {CANARY_SECRET}"},
        timeout=20,
    )
    assert r2.status_code == 200, f"/sessions/login failed: {r2.status_code} {r2.text}"
    login_data = r2.json()
    session_key = login_data["session_key"]
    assert login_data["persisted_in"] == "DynamoDBSessionStore", login_data
    print(f"  [PASS] POST /sessions/login -> session_key={session_key} (DynamoDB)")

    # 3. Stateless record fetch reusing DynamoDB session cookies + bounded pagination (2 pages = 20 quotes)
    r3 = requests.get(f"{base_url}/records", params={"session_key": session_key, "max_pages": 2}, timeout=20)
    assert r3.status_code == 200, f"/records failed: {r3.status_code} {r3.text}"
    rec_data = r3.json()
    assert rec_data["count"] == 20, rec_data
    print(f"  [PASS] GET /records?max_pages=2 -> {rec_data['count']} live paginated records (first author: {rec_data['records'][0]['author']})")

    # 3b. Verify second registered adapter (json_api_portal in sandbox mode) through same DynamoDB + Lambda handler
    r3b_login = requests.post(
        f"{base_url}/sessions/login",
        params={"portal": "json_api_portal", "mode": "sandbox"},
        json={"username": "ops-user", "password": CANARY_SECRET},
        timeout=20,
    )
    assert r3b_login.status_code == 200, f"json_api_portal login failed: {r3b_login.status_code} {r3b_login.text}"
    spa_key = r3b_login.json()["session_key"]
    r3b_rec = requests.get(f"{base_url}/records", params={"session_key": spa_key, "max_pages": 2}, timeout=20)
    assert r3b_rec.status_code == 200 and r3b_rec.json()["count"] == 3, r3b_rec.text
    print(f"  [PASS] Second adapter (json_api_portal) -> 3 paginated SPA records via adapter registry")

    # 4. PyMuPDF + regex extraction on Lambda
    r4 = requests.post(f"{base_url}/pdf/parse", json={"pdf_base64": _make_live_test_pdf_b64()}, timeout=20)
    assert r4.status_code == 200, f"/pdf/parse failed: {r4.status_code} {r4.text}"
    pdf_data = r4.json()
    assert pdf_data["fields"]["filing_id"] == "SRN-2026-LIVE01", pdf_data
    print(f"  [PASS] POST /pdf/parse -> fields={pdf_data['fields']}")

    # 5. Fail-closed 501 pending_capture refusal on irreversible filing
    r5 = requests.post(f"{base_url}/filings/submit", json={"filing_id": "SRN-2026-LIVE01"}, timeout=15)
    assert r5.status_code == 501, f"/filings/submit expected 501, got {r5.status_code} {r5.text}"
    sub_data = r5.json()
    assert sub_data["error"] == "pending_capture" and sub_data["details"]["irreversible"] is True, sub_data
    print(f"  [PASS] POST /filings/submit -> HTTP 501 pending_capture (fail-closed)")

    # 6. Verify real AWS CloudWatch Logs contain [REDACTED] and ZERO canary secrets
    print("  Checking AWS CloudWatch Logs for secret redaction (waiting 5s for log delivery)...")
    time.sleep(5)
    logs = boto3.client("logs", region_name=region)
    start_ms = int((time.time() - 180) * 1000)
    events = logs.filter_log_events(logGroupName=log_group, startTime=start_ms, limit=50).get("events", [])
    combined = "\n".join(e.get("message", "") for e in events)
    assert CANARY_SECRET not in combined, "SECRET LEAKED INTO CLOUDWATCH LOGS!"
    assert "[REDACTED]" in combined, "Expected [REDACTED] marker in CloudWatch Logs!"
    print(f"  [PASS] CloudWatch Logs verified ({len(events)} log events): ZERO leaked secrets, [REDACTED] confirmed.")
    print("\nALL LIVE AWS SMOKE TESTS PASSED!")


if __name__ == "__main__":
    main()
