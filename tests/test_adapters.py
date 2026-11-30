"""Tests for portal adapters: CSRF replay, sandbox fixtures, 501 refusal, 403/WAF classification."""

from __future__ import annotations

from unittest.mock import MagicMock

import pytest

from portal_bridge.adapters import (
    ChallengeRequiredError,
    PendingCaptureError,
    PortalAuthError,
    PortalBlockedError,
    QuotesPortalAdapter,
    classify_http_failure,
)
from portal_bridge.adapters.quotes_portal import extract_csrf_token, parse_quotes_html


def test_sandbox_login_and_fetch_records():
    adapter = QuotesPortalAdapter(mode="sandbox")
    cookies = adapter.login("alice", "super-secret-pass")
    assert cookies["session"] == "sandbox-verified-cookie"

    records = adapter.fetch_records(cookies)
    assert len(records) == 2
    assert records[0]["author"] == "Albert Einstein"
    assert "change" in records[0]["tags"]


def test_submit_filing_fails_closed_with_501_pending_capture():
    adapter = QuotesPortalAdapter(mode="sandbox")
    with pytest.raises(PendingCaptureError) as exc_info:
        adapter.submit_filing(cookies={"session": "abc"}, payload={"filing_id": "MCA-2026-01"})

    err = exc_info.value
    assert err.status_code == 501
    assert err.error_code == "pending_capture"
    assert err.details["irreversible"] is True
    assert err.details["status"] == "pending_capture"


def test_sandbox_human_in_the_loop_challenge_hook():
    adapter_without_hook = QuotesPortalAdapter(mode="sandbox")
    with pytest.raises(ChallengeRequiredError) as exc_info:
        adapter_without_hook.login("alice", "pass", require_sandbox_challenge=True)
    assert exc_info.value.status_code == 428

    adapter_with_hook = QuotesPortalAdapter(mode="sandbox", challenge_provider=lambda meta: "human-verified-otp")
    cookies = adapter_with_hook.login("alice", "pass", require_sandbox_challenge=True)
    assert "session" in cookies


def test_live_replay_sends_csrf_and_required_headers():
    fake_session = MagicMock()
    fake_session.headers = {}
    fake_session.cookies.get_dict.return_value = {"session": "live-cookie-xyz"}

    get_resp = MagicMock(status_code=200, headers={}, text='<input type="hidden" name="csrf_token" value="tok_42"/>')
    post_resp = MagicMock(status_code=200, headers={}, text='<a href="/logout">Logout</a>')
    fake_session.get.return_value = get_resp
    fake_session.post.return_value = post_resp

    adapter = QuotesPortalAdapter(mode="live", session_factory=lambda: fake_session)
    cookies = adapter.login("demo", "pass123")

    assert cookies == {"session": "live-cookie-xyz"}
    _, post_kwargs = fake_session.post.call_args
    assert post_kwargs["data"]["csrf_token"] == "tok_42"
    assert post_kwargs["headers"]["Origin"] == "https://quotes.toscrape.com"
    assert post_kwargs["headers"]["Referer"] == "https://quotes.toscrape.com/login"
    assert post_kwargs["timeout"] == (5.0, 15.0)


def test_live_403_waf_classified_as_portal_blocked():
    fake_session = MagicMock()
    fake_session.headers = {}
    fake_session.get.return_value = MagicMock(
        status_code=403,
        headers={"Server": "cloudflare"},
        text="Access Denied - cf-ray: 12345",
    )

    adapter = QuotesPortalAdapter(mode="live", session_factory=lambda: fake_session)
    with pytest.raises(PortalBlockedError) as exc_info:
        adapter.login("demo", "pass123")

    assert exc_info.value.status_code == 502
    assert exc_info.value.details["category"] == "waf_or_bot_gate"


def test_classify_http_failure_distinguishes_csrf_vs_rate_limit():
    csrf_diag = classify_http_failure(403, {"Server": "nginx"}, "Invalid CSRF token")
    assert csrf_diag["category"] == "missing_header_or_csrf"

    rl_diag = classify_http_failure(429, {"Retry-After": "30"}, "Too many requests")
    assert rl_diag["category"] == "rate_limited"
    assert rl_diag["retry_after"] == "30"


def test_missing_csrf_raises_auth_error():
    with pytest.raises(PortalAuthError):
        extract_csrf_token("<html><body><form></form></body></html>")


def test_parse_quotes_detects_unauthenticated_page():
    is_auth, records = parse_quotes_html("<html><body><a href='/login'>Login</a></body></html>")
    assert is_auth is False
    assert records == []
