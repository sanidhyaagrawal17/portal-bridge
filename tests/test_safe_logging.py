"""Tests proving zero secrets, cookies, or tokens leak into CloudWatch logs."""

from __future__ import annotations

import json
import logging

from portal_bridge.safe_logging import REDACTED, JsonRedactingFormatter, get_logger, log_event, redact_value


def test_redact_value_recursively_masks_nested_secrets():
    raw = {
        "username": "sanidhya",
        "password": "MySecretPassword!123",
        "cookie_count": 2,
        "headers": {
            "Authorization": "Bearer eyJhbGciOiJIUzI1NiJ9.secret",
            "Cookie": "session=abc999secret",
            "Referer": "https://quotes.toscrape.com/login",
        },
        "query": "user=abc&csrf_token=csrf_leak_999&page=1",
    }
    safe = redact_value(raw)
    assert safe["username"] == "sanidhya"
    assert safe["password"] == REDACTED
    assert safe["cookie_count"] == 2
    assert safe["headers"]["Authorization"] == REDACTED
    assert safe["headers"]["Cookie"] == REDACTED
    assert safe["headers"]["Referer"] == "https://quotes.toscrape.com/login"
    assert "csrf_leak_999" not in safe["query"]
    assert REDACTED in safe["query"]


def test_log_event_never_emits_secrets_to_caplog(caplog):
    logger = get_logger("portal_bridge.test_redaction")
    formatter = JsonRedactingFormatter()
    with caplog.at_level(logging.INFO, logger="portal_bridge.test_redaction"):
        log_event(
            logger,
            logging.INFO,
            "Auth attempt with Bearer SECRET_JWT_XYZ",
            username="demo",
            password="ULTRA_SECRET_PASSWORD_777",
            cookies={"session": "COOKIE_VALUE_888"},
            csrf_token="CSRF_VALUE_999",
            cookie_count=1,
        )

    formatted_lines = [formatter.format(rec) for rec in caplog.records]
    combined = "\n".join(formatted_lines)
    assert "ULTRA_SECRET_PASSWORD_777" not in combined
    assert "COOKIE_VALUE_888" not in combined
    assert "CSRF_VALUE_999" not in combined
    assert "SECRET_JWT_XYZ" not in combined
    parsed = json.loads(formatted_lines[-1])
    assert parsed["context"]["cookie_count"] == 1
    assert parsed["context"]["password"] == REDACTED
    assert parsed["context"]["cookies"] == REDACTED
