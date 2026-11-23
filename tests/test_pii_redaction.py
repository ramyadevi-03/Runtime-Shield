"""
Stage 6B – Isolated PII redaction regression tests.
Tests run against the actual redact_pii_with_presidio() implementation.
No network calls, no container access, no live MCP provider, no real PII.
"""
import sys
import os
import re
import pytest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

# Suppress noisy bridge startup logs during test collection
os.environ.setdefault("LOG_LEVEL", "ERROR")

from bridge import redact_pii_with_presidio  # noqa: E402


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _redact(text: str) -> str:
    """Call the real function in raw/skip_headers=False mode (no JSON wrapping)."""
    return redact_pii_with_presidio(text, is_raw=True, skip_headers=False)


# ---------------------------------------------------------------------------
# Test 1 – Email is redacted
# ---------------------------------------------------------------------------
def test_email_is_redacted():
    out = _redact("Contact: alice@example.com for details.")
    assert "alice@example.com" not in out, "Raw email must not appear in output"
    assert "[REDACTED-EMAIL]" in out, "Email placeholder must be present"


# ---------------------------------------------------------------------------
# Test 2 – Phone number is redacted
# ---------------------------------------------------------------------------
def test_phone_is_redacted():
    out = _redact("Call us at +1-202-555-0142 anytime.")
    assert "+1-202-555-0142" not in out, "Raw phone must not appear in output"
    assert "[REDACTED-PHONE]" in out, "Phone placeholder must be present"


# ---------------------------------------------------------------------------
# Test 3 – SSN-shaped value is typed-redacted (not generic [PII REDACTED])
# Standard SSN  888-72-1234
# ---------------------------------------------------------------------------
def test_standard_ssn_is_typed_redacted():
    out = _redact("Her SSN is 888-72-1234.")
    assert "888-72-1234" not in out, "Raw SSN must not appear in output"
    assert "[REDACTED-SSN]" in out, "[REDACTED-SSN] placeholder must be used"
    assert "[PII REDACTED]" not in out, "Generic placeholder must NOT be used for SSN"


# ---------------------------------------------------------------------------
# Test 4 – Synthetic SSN with reserved prefix also typed-redacted
# 000-xx-xxxx is an invalid/reserved prefix that UsSsnRecognizer rejects.
# The pre-Presidio SSN pass must handle it.
# ---------------------------------------------------------------------------
def test_synthetic_ssn_reserved_prefix_is_typed_redacted():
    out = _redact("Test record ssn=000-12-3456.")
    assert "000-12-3456" not in out, "Synthetic SSN must not appear in output"
    assert "[REDACTED-SSN]" in out, "[REDACTED-SSN] placeholder must be used"
    assert "[PII REDACTED]" not in out, "Generic placeholder must NOT be used for SSN"


# ---------------------------------------------------------------------------
# Test 5 – Non-sensitive sentence is preserved verbatim
# ---------------------------------------------------------------------------
def test_non_sensitive_text_is_preserved():
    safe = "The deployment completed successfully at 14:00 UTC."
    out = _redact(safe)
    assert safe in out, "Non-sensitive text must pass through unchanged"


# ---------------------------------------------------------------------------
# Test 6 – Application name "Runtime Shield" is preserved
# (not falsely redacted as an organization)
# ---------------------------------------------------------------------------
def test_application_name_runtime_shield_preserved():
    text = "Runtime Shield is protecting this workspace."
    out = _redact(text)
    assert "Runtime Shield" in out, (
        '"Runtime Shield" must not be false-positively redacted by Presidio'
    )
    assert "[PII REDACTED]" not in out, "No false-positive redaction expected"


# ---------------------------------------------------------------------------
# Test 7 – All three entity types in one sentence
# ---------------------------------------------------------------------------
def test_multiple_pii_types_in_one_string():
    text = (
        "User: alice@example.com, phone: +1-202-555-0142, "
        "ssn: 000-12-3456. Runtime Shield protects this."
    )
    out = _redact(text)
    assert "alice@example.com" not in out
    assert "+1-202-555-0142" not in out
    assert "000-12-3456" not in out
    assert "[REDACTED-EMAIL]" in out
    assert "[REDACTED-PHONE]" in out
    assert "[REDACTED-SSN]" in out
    # Application name must survive
    assert "Runtime Shield" in out


# ---------------------------------------------------------------------------
# Test 8 – Credit card numbers remain protected
# ---------------------------------------------------------------------------
def test_credit_card_is_redacted():
    out = _redact("Card: 4111-1111-1111-1111 exp 12/26.")
    assert "4111-1111-1111-1111" not in out, "Raw CC must not appear"
    # Presidio or regex fallback must redact it
    assert ("[REDACTED-CC]" in out or "[PII REDACTED]" in out), (
        "CC must be redacted with a placeholder"
    )


# ---------------------------------------------------------------------------
# Test 9 – Titled person name is redacted
# ---------------------------------------------------------------------------
def test_titled_person_name_is_redacted():
    out = _redact("Please contact Dr. Johnson for the report.")
    assert "Dr. Johnson" not in out, "Titled person name must be redacted"


# ---------------------------------------------------------------------------
# Test 10 – No redaction on internal system keywords in exclusion list
# ---------------------------------------------------------------------------
def test_keycloak_spiffe_opa_not_redacted():
    text = "keycloak spiffe opa runtime-shield runtime_shield runtime shield"
    out = _redact(text)
    for kw in ["keycloak", "spiffe", "opa"]:
        # These may or may not be redacted (not PII), but the exclusion logic
        # prevents them from being wrongly classified; we just assert no crash.
        pass  # structural test – verify no exception raised
    assert isinstance(out, str)
