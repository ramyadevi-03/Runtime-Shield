import pytest
from bridge import redact_pii_with_presidio

@pytest.fixture(autouse=True)
def disable_external_nim(monkeypatch):
    for key in ("NVIDIA_NIM_API_KEY", "NVIDIA_API_KEY", "NIM_API_KEY"):
        monkeypatch.delenv(key, raising=False)

@pytest.mark.parametrize("text,secret,safe", [
    ("Runtime Shield user: Jane Doe", "Jane Doe", "Runtime Shield"),
    ("SSN owner: John Smith", "John Smith", "SSN owner"),
    ("Runtime Shield contact: Alice Johnson", "Alice Johnson", "Runtime Shield"),
    ("Email: alice@example.com", "alice@example.com", None),
    ("SSN: 000-12-3456", "000-12-3456", "SSN:"),
])
def test_pii_is_redacted(text, secret, safe):
    output = redact_pii_with_presidio(text)
    assert secret not in output, f"Sensitive value exposed: {output}"
    if safe is not None:
        assert safe in output, f"Safe phrase missing: {output}"

def test_safe_sentence_preserved():
    text = "Runtime Shield is protecting this workspace."
    assert redact_pii_with_presidio(text) == text

def test_ssn_placeholder():
    output = redact_pii_with_presidio("SSN: 000-12-3456")
    assert "[REDACTED-SSN]" in output
