"""PyMuPDF + regex structured PDF parser with AWS Lambda 6 MB payload guard."""

from __future__ import annotations

import base64
import re
from typing import Any

import pymupdf

from .adapters.base import PortalBridgeError
from .config import MAX_LAMBDA_SYNC_PAYLOAD_BYTES


class PayloadTooLargeError(PortalBridgeError):
    """Raised when a PDF payload exceeds AWS Lambda's 6 MB synchronous limit."""

    status_code = 413
    error_code = "payload_too_large"


class InvalidDocumentError(PortalBridgeError):
    """Raised when input is not a valid base64/binary PDF document."""

    status_code = 400
    error_code = "invalid_pdf"


_FIELD_PATTERNS: dict[str, re.Pattern[str]] = {
    "filing_id": re.compile(r"(?i)(?:filing\s*id|acknowledg(?:e)?ment\s*no\.?|srn)\s*[:#\-]\s*([A-Z0-9\-/]{4,32})"),
    "case_number": re.compile(r"(?i)(?:case\s*no\.?|cnr\s*no\.?)\s*[:#\-]\s*([A-Z0-9\-/]{4,32})"),
    "filing_date": re.compile(r"(?i)(?:filing\s*date|date)\s*[:\-]\s*(\d{4}-\d{2}-\d{2}|\d{2}/\d{2}/\d{4})"),
    "entity_name": re.compile(r"(?i)(?:entity|applicant|petitioner)\s*[:\-]\s*([A-Za-z0-9 &.,'()-]{2,80})"),
    "status": re.compile(r"(?i)\bstatus\s*[:\-]\s*([A-Za-z _\-]{2,40})"),
    "amount_inr": re.compile(r"(?i)(?:fee\s*paid|amount)\s*[:\-]\s*(?:INR|Rs\.?|₹)\s*([0-9,]+(?:\.\d{1,2})?)"),
}


def decode_pdf_payload(raw_bytes: bytes | None = None, *, base64_data: str | None = None) -> bytes:
    """Decode raw or base64 PDF input while enforcing the Lambda 6 MB sync limit."""
    if base64_data is not None:
        # Guard before base64 decoding so oversized payloads fail immediately
        estimated_bytes = (len(base64_data) * 3) // 4
        if estimated_bytes > MAX_LAMBDA_SYNC_PAYLOAD_BYTES:
            raise PayloadTooLargeError(
                f"Decoded PDF (~{estimated_bytes} bytes) exceeds AWS Lambda 6 MB sync payload limit; use S3 pre-signed URL.",
                details={"limit_bytes": MAX_LAMBDA_SYNC_PAYLOAD_BYTES, "estimated_bytes": estimated_bytes},
            )
        try:
            pdf_bytes = base64.b64decode(base64_data, validate=True)
        except Exception as exc:
            raise InvalidDocumentError("Invalid base64-encoded PDF payload.") from exc
    elif raw_bytes is not None:
        pdf_bytes = raw_bytes
    else:
        raise InvalidDocumentError("Provide either raw PDF bytes or 'pdf_base64'.")

    if len(pdf_bytes) > MAX_LAMBDA_SYNC_PAYLOAD_BYTES:
        raise PayloadTooLargeError(
            f"PDF payload ({len(pdf_bytes)} bytes) exceeds AWS Lambda 6 MB sync limit; offload to S3.",
            details={"limit_bytes": MAX_LAMBDA_SYNC_PAYLOAD_BYTES, "actual_bytes": len(pdf_bytes)},
        )

    if not pdf_bytes.startswith(b"%PDF"):
        raise InvalidDocumentError("Payload does not start with a valid %PDF header.")

    return pdf_bytes


def parse_filing_pdf(pdf_bytes: bytes) -> dict[str, Any]:
    """Extract text and structured regulatory/filing fields from a PDF using PyMuPDF + regex."""
    if len(pdf_bytes) > MAX_LAMBDA_SYNC_PAYLOAD_BYTES:
        raise PayloadTooLargeError(
            f"PDF payload ({len(pdf_bytes)} bytes) exceeds AWS Lambda 6 MB sync limit; offload to S3.",
            details={"limit_bytes": MAX_LAMBDA_SYNC_PAYLOAD_BYTES, "actual_bytes": len(pdf_bytes)},
        )

    try:
        doc = pymupdf.open(stream=pdf_bytes, filetype="pdf")
    except Exception as exc:
        raise InvalidDocumentError("Failed to open PDF stream with PyMuPDF.") from exc

    try:
        pages_text = [page.get_text("text") for page in doc]
        page_count = len(doc)
    finally:
        doc.close()

    full_text = "\n".join(pages_text)
    extracted: dict[str, str | None] = {}
    for field_name, pattern in _FIELD_PATTERNS.items():
        match = pattern.search(full_text)
        extracted[field_name] = match.group(1).strip() if match else None

    return {
        "page_count": page_count,
        "byte_size": len(pdf_bytes),
        "fields": extracted,
        "text_preview": full_text[:300].strip(),
    }
