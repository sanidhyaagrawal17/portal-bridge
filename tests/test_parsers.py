"""Tests for PyMuPDF + regex extraction and AWS Lambda 6 MB payload guard."""

from __future__ import annotations

import base64
from pathlib import Path

import pymupdf
import pytest

from portal_bridge.config import MAX_LAMBDA_SYNC_PAYLOAD_BYTES
from portal_bridge.parsers import (
    InvalidDocumentError,
    PayloadTooLargeError,
    decode_pdf_payload,
    parse_filing_pdf,
)

FIXTURE_PDF = Path(__file__).resolve().parents[1] / "fixtures" / "sample_filing.pdf"


def _make_sample_pdf_bytes(text: str) -> bytes:
    doc = pymupdf.open()
    page = doc.new_page()
    page.insert_text((72, 72), text, fontsize=11)
    pdf_bytes = doc.tobytes()
    doc.close()
    return pdf_bytes


def test_parse_filing_pdf_extracts_structured_fields():
    sample_text = (
        "REGULATORY ACKNOWLEDGEMENT RECEIPT\n"
        "Filing ID: SRN-2026-88412\n"
        "Case No: CNR-GJAH01-00921\n"
        "Filing Date: 2026-11-30\n"
        "Applicant: Acme Legal Tech Pvt Ltd\n"
        "Status: ACCEPTED\n"
        "Fee Paid: INR 1,500.00\n"
    )
    pdf_bytes = _make_sample_pdf_bytes(sample_text)
    encoded = base64.b64encode(pdf_bytes).decode("ascii")

    decoded = decode_pdf_payload(base64_data=encoded)
    result = parse_filing_pdf(decoded)

    assert result["page_count"] == 1
    assert result["fields"]["filing_id"] == "SRN-2026-88412"
    assert result["fields"]["case_number"] == "CNR-GJAH01-00921"
    assert result["fields"]["filing_date"] == "2026-11-30"
    assert result["fields"]["entity_name"] == "Acme Legal Tech Pvt Ltd"
    assert result["fields"]["status"] == "ACCEPTED"
    assert result["fields"]["amount_inr"] == "1,500.00"


def test_oversized_pdf_rejected_with_413_lambda_limit():
    oversized = b"%PDF-1.4\n" + (b"0" * (MAX_LAMBDA_SYNC_PAYLOAD_BYTES + 1024))
    with pytest.raises(PayloadTooLargeError) as exc_info:
        decode_pdf_payload(raw_bytes=oversized)
    assert exc_info.value.status_code == 413


def test_invalid_non_pdf_payload_rejected_with_400():
    bad_b64 = base64.b64encode(b"not a pdf at all").decode("ascii")
    with pytest.raises(InvalidDocumentError) as exc_info:
        decode_pdf_payload(base64_data=bad_b64)
    assert exc_info.value.status_code == 400


def test_parse_saved_fixture_pdf():
    pdf_bytes = decode_pdf_payload(raw_bytes=FIXTURE_PDF.read_bytes())
    result = parse_filing_pdf(pdf_bytes)
    assert result["page_count"] == 1
    assert result["fields"]["filing_id"] == "SRN-2026-FIX01"
    assert result["fields"]["status"] == "ACCEPTED"
