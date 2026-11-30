"""Tests for HAR multi-step flow analysis and secret redaction."""

from __future__ import annotations

import json
from pathlib import Path

from portal_bridge.har_analyzer import analyze_har_file, main as har_cli_main
from portal_bridge.safe_logging import REDACTED

FIXTURE_HAR = Path(__file__).resolve().parents[1] / "fixtures" / "quotes_login_flow.har"


def test_har_analyzer_extracts_sequence_filters_static_and_redacts_secrets():
    summary = analyze_har_file(FIXTURE_HAR)

    # 4 total entries in HAR; 1 static .css entry filtered out -> 3 API steps
    assert summary["total_entries"] == 4
    assert summary["api_steps_count"] == 3

    paths = [(s["method"], s["path"], s["status"]) for s in summary["steps"]]
    assert paths == [
        ("GET", "/login", 200),
        ("POST", "/login", 302),
        ("GET", "/", 200),
    ]

    # Verify CSRF source, cookie reuse, and Authorization handoffs were detected
    handoffs_text = " ".join(summary["handoffs"])
    assert "embeds hidden csrf_token" in handoffs_text
    assert "reuses cookies: ['session']" in handoffs_text
    assert "redacted CSRF token" in handoffs_text
    assert "redacted Authorization header" in handoffs_text

    # Verify NO raw secret values survive anywhere in serialized output
    dumped = json.dumps(summary)
    assert "SUPER_SECRET_PASSWORD" not in dumped
    assert "LIVE_CSRF_SECRET_123" not in dumped
    assert "eyJjc3JmX3Rva2VuIjoic2VjcmV0In0" not in dumped
    assert "TOP_SECRET_JWT_TOKEN" not in dumped
    assert REDACTED in dumped


def test_har_analyzer_cli_entrypoint(capsys):
    exit_code = har_cli_main([str(FIXTURE_HAR)])
    assert exit_code == 0
    out = json.loads(capsys.readouterr().out)
    assert out["api_steps_count"] == 3
