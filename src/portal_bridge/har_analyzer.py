"""Multi-step HAR file analyzer with automatic sensitive-header redaction.

Reads Chrome DevTools / browser .har captures, filters out static noise
(CSS/JS/images/fonts), extracts the ordered HTTP sequence, highlights
Set-Cookie -> Cookie and CSRF token handoffs, and redacts secrets before output.
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

from .safe_logging import REDACTED, redact_value

STATIC_EXTENSIONS = (".css", ".js", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".woff", ".woff2")
SENSITIVE_HEADER_NAMES = frozenset({"cookie", "set-cookie", "authorization", "x-csrf-token", "x-api-key"})
_HTML_CSRF_RE = re.compile(r'name=["\']csrf_token["\']', re.IGNORECASE)


def _headers_to_map(headers: list[dict[str, Any]]) -> dict[str, list[str]]:
    grouped: dict[str, list[str]] = {}
    for item in headers:
        name = str(item.get("name", "")).lower().strip()
        value = str(item.get("value", ""))
        if not name:
            continue
        grouped.setdefault(name, []).append(value)
    return grouped


def _extract_cookie_names(cookie_headers: list[str]) -> list[str]:
    names: list[str] = []
    for raw in cookie_headers:
        for part in raw.split(";"):
            part = part.strip()
            if "=" in part:
                cookie_name = part.split("=", 1)[0].strip()
                if cookie_name and cookie_name.lower() not in ("path", "domain", "expires", "max-age", "samesite"):
                    names.append(cookie_name)
    return sorted(set(names))


def _extract_post_keys(post_data: dict[str, Any] | None) -> dict[str, Any]:
    if not post_data:
        return {}
    if post_data.get("params"):
        raw = {str(p.get("name", "")): str(p.get("value", "")) for p in post_data["params"]}
        return redact_value(raw)
    text = post_data.get("text", "")
    mime = str(post_data.get("mimeType", "")).lower()
    if "application/json" in mime and text:
        try:
            return redact_value(json.loads(text))
        except json.JSONDecodeError:
            return {"raw_json": REDACTED}
    if "application/x-www-form-urlencoded" in mime and text:
        parsed = {k: v[0] if len(v) == 1 else v for k, v in parse_qs(text, keep_blank_values=True).items()}
        return redact_value(parsed)
    return {}


def analyze_har_dict(har_data: dict[str, Any], *, include_static: bool = False) -> dict[str, Any]:
    """Summarize a parsed HAR dict into an ordered, secret-safe API sequence."""
    entries = har_data.get("log", {}).get("entries", [])
    steps: list[dict[str, Any]] = []
    cookies_issued: set[str] = set()
    handoffs: list[str] = []

    for idx, entry in enumerate(entries, start=1):
        req = entry.get("request", {})
        resp = entry.get("response", {})
        url = str(req.get("url", ""))
        parsed = urlparse(url)

        if not include_static and parsed.path.lower().endswith(STATIC_EXTENSIONS):
            continue

        req_headers = _headers_to_map(req.get("headers", []))
        resp_headers = _headers_to_map(resp.get("headers", []))

        sent_cookies = _extract_cookie_names(req_headers.get("cookie", []))
        set_cookies = _extract_cookie_names(resp_headers.get("set-cookie", []))
        post_fields = _extract_post_keys(req.get("postData"))

        reused = sorted(cookies_issued.intersection(sent_cookies))
        if reused:
            handoffs.append(f"Step {len(steps) + 1} ({req.get('method')} {parsed.path}) reuses cookies: {reused}")
        if any("csrf" in k.lower() for k in post_fields):
            handoffs.append(f"Step {len(steps) + 1} ({req.get('method')} {parsed.path}) submits redacted CSRF token")
        if "authorization" in req_headers:
            handoffs.append(f"Step {len(steps) + 1} ({req.get('method')} {parsed.path}) sends redacted Authorization header")
        resp_body_text = str(resp.get("content", {}).get("text", ""))
        if resp_body_text and _HTML_CSRF_RE.search(resp_body_text):
            handoffs.append(f"Step {len(steps) + 1} ({req.get('method')} {parsed.path}) response HTML embeds hidden csrf_token")
        cookies_issued.update(set_cookies)

        safe_req_headers = {
            k: (REDACTED if k in SENSITIVE_HEADER_NAMES else v[0])
            for k, v in req_headers.items()
            if k in ("referer", "origin", "content-type", "user-agent", "cookie", "authorization")
        }

        steps.append(
            {
                "step": len(steps) + 1,
                "har_entry_index": idx,
                "method": req.get("method", "GET"),
                "host": parsed.netloc,
                "path": parsed.path or "/",
                "status": resp.get("status"),
                "redirect_location": resp_headers.get("location", [None])[0],
                "sent_cookie_names": sent_cookies,
                "set_cookie_names": set_cookies,
                "request_headers": safe_req_headers,
                "post_fields": post_fields,
            }
        )

    return {
        "total_entries": len(entries),
        "api_steps_count": len(steps),
        "steps": steps,
        "handoffs": handoffs,
    }


def analyze_har_file(har_path: str | Path, *, include_static: bool = False) -> dict[str, Any]:
    """Load a .har file from disk and return its redacted API sequence summary."""
    raw = json.loads(Path(har_path).read_text(encoding="utf-8"))
    return analyze_har_dict(raw, include_static=include_static)


def main(argv: list[str] | None = None) -> int:
    args = argv if argv is not None else sys.argv[1:]
    if not args:
        print("Usage: python -m portal_bridge.har_analyzer <path/to/capture.har>", file=sys.stderr)
        return 2
    summary = analyze_har_file(args[0])
    print(json.dumps(summary, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
