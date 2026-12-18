"""Presidio detection and the admin write boundary."""

import socket

import pytest
import spacy
import tldextract

import app as app_module
import memory
import redact

SSN = "123-45-6789"
CARD = "4242 4242 4242 4242"
EMAIL = "alex@example.com"
PHONE = "+1 202-555-0123"
IP = "192.0.2.4"
CONTACT = f"Email {EMAIL}, call {PHONE}, IP {IP}."
REDACTED_CONTACT = "Email [REDACTED], call [REDACTED], IP [REDACTED]."


@pytest.mark.parametrize(
    ("label", "value", "entity_type"),
    [
        ("SSN ", SSN, "US_SSN"),
        ("", "321-54-9876", "US_SSN"),
        ("card ", CARD, "CREDIT_CARD"),
        ("IBAN ", "GB82 WEST 1234 5698 7654 32", "IBAN_CODE"),
        ("IBAN ", "gb82 west 1234 5698 7654 32", "IBAN_CODE"),
        ("passport #", "A12345678", "US_PASSPORT"),
        ("bank account: ", "483633429156", "US_BANK_NUMBER"),
        ("bank account is ", "1234567890", "US_BANK_NUMBER"),
        ("bank account number is #", "1234567890", "US_BANK_NUMBER"),
        ("driver's license ", "A1234567", "US_DRIVER_LICENSE"),
        ("NHS number: ", "943 476 5919", "UK_NHS"),
        ("", EMAIL, "EMAIL_ADDRESS"),
        ("", PHONE, "PHONE_NUMBER"),
        ("", IP, "IP_ADDRESS"),
    ],
)
def test_scan_and_redact(label, value, entity_type):
    text = label + value
    findings = redact.scan(text)
    matches = [item for item in findings if item["entity_type"] == entity_type]
    assert len(matches) == 1
    finding = matches[0]
    assert set(finding) == {"entity_type", "start", "end", "score"}
    assert text[finding["start"]:finding["end"]] == value
    assert finding["score"] > 0
    assert redact.redact(text) == label + "[REDACTED]"


@pytest.mark.parametrize("text", ["Alice Smith", "", "   "])
def test_scan_empty_or_plain_text(text):
    assert redact.scan(text) == []
    assert redact.redact(text) == text
    assert redact.gate_text(text, mode="enforce") == redact.GateResult(text, "enforce:clean")


@pytest.mark.parametrize("category", ["C1", "B1", "A2"])
def test_driving_licence_categories_are_not_license_numbers(category):
    text = f"driving licence is {category}"
    assert redact.gate_text(text, mode="enforce") == redact.GateResult(text, "enforce:clean")


def test_labeled_driver_license_number_is_rejected():
    with pytest.raises(redact.PiiRejectedError) as err:
        redact.gate_text("driver's license is D1234567", mode="enforce")
    assert err.value.entity_types == ["US_DRIVER_LICENSE"]


def test_cold_scan_needs_no_network_or_spacy_model(monkeypatch):
    def unavailable(*args, **kwargs):
        raise AssertionError("offline recognizers must not call this")

    monkeypatch.setattr(socket.socket, "connect", unavailable)
    monkeypatch.setattr(spacy, "load", unavailable)
    monkeypatch.setattr(tldextract, "extract", unavailable)
    redact._analyzer.cache_clear()
    assert redact.redact(CONTACT) == REDACTED_CONTACT


@pytest.fixture(params=["memories", "notes"])
def writer(request, configured_app, monkeypatch):
    monkeypatch.delenv("PII_GATE_MODE", raising=False)
    monkeypatch.setattr(app_module.limiter, "enabled", False)
    monkeypatch.setattr(memory, "_fernet", None)
    table = request.param
    if table == "memories":
        path, field = "/api/memory/caller-hash", "fact"
    else:
        path, field = "/api/notes", "note"

    def post(text):
        return configured_app.post(
            path, json={field: text}, headers={"Authorization": "Bearer test-secret-key"},
        )

    def rows():
        return memory._query(f"SELECT {field}, pii_verdict FROM {table}")

    return post, rows


@pytest.mark.parametrize(("text", "entity_type"), [(f"SSN {SSN}", "US_SSN"), (f"card {CARD}", "CREDIT_CARD")])
def test_structured_secrets_rejected_before_storage(writer, caplog, text, entity_type):
    post, rows = writer
    response = post(text)
    assert response.status_code == 422
    assert response.json() == {"detail": {"entity_types": [entity_type]}}
    assert text not in caplog.text
    assert rows() == []


@pytest.mark.parametrize(
    ("text", "stored", "verdict"),
    [
        ("Alice Smith", "Alice Smith", "enforce:clean"),
        (CONTACT, REDACTED_CONTACT, "enforce:EMAIL_ADDRESS,IP_ADDRESS,PHONE_NUMBER"),
        ("2025550123", "[REDACTED]", "enforce:PHONE_NUMBER"),
    ],
)
def test_enforced_writes_store_only_checked_text(writer, text, stored, verdict):
    post, rows = writer
    response = post(text)
    assert response.status_code == 200, response.text
    assert rows() == [(stored, verdict)]


def test_prompt_assembly_uses_stored_redaction_not_a_new_scan(writer, monkeypatch):
    post, _ = writer
    assert post(CONTACT).status_code == 200
    monkeypatch.setattr(redact, "scan", _fail)
    context = app_module.build_memory_context("caller-hash")
    assert REDACTED_CONTACT in context
    assert EMAIL not in context and PHONE not in context and IP not in context


def test_log_mode_keeps_original_and_logs_only_categories(writer, monkeypatch, caplog):
    post, rows = writer
    monkeypatch.setenv("PII_GATE_MODE", "log")
    text = f"SSN {SSN}, email {EMAIL}"
    assert post(text).status_code == 200
    assert rows() == [(text, "log:EMAIL_ADDRESS,US_SSN")]
    assert "PII gate observed categories: EMAIL_ADDRESS, US_SSN" in caplog.text
    assert SSN not in caplog.text and EMAIL not in caplog.text


def _fail(*args, **kwargs):
    raise RuntimeError(f"private error with {EMAIL}")


def test_off_mode_never_scans(writer, monkeypatch):
    post, rows = writer
    monkeypatch.setenv("PII_GATE_MODE", "off")
    monkeypatch.setattr(redact, "scan", _fail)
    assert post(CONTACT).status_code == 200
    assert rows() == [(CONTACT, None)]


def test_log_mode_scan_failure_stays_observational(writer, monkeypatch, caplog):
    post, rows = writer
    monkeypatch.setenv("PII_GATE_MODE", "log")
    monkeypatch.setattr(redact, "scan", _fail)
    assert post(CONTACT).status_code == 200
    assert rows() == [(CONTACT, None)]
    assert "PII gate could not process the write" in caplog.text
    assert EMAIL not in caplog.text


@pytest.mark.parametrize("stage", ["scan", "anonymize"])
def test_enforce_fails_closed_when_processing_fails(writer, stage, monkeypatch, caplog):
    post, rows = writer
    if stage == "scan":
        monkeypatch.setattr(redact, "scan", _fail)
    else:
        monkeypatch.setattr(redact.AnonymizerEngine, "anonymize", _fail)
    response = post(CONTACT)
    assert response.status_code == 503
    assert response.json() == {"detail": "PII gate is unavailable"}
    assert EMAIL not in caplog.text
    assert rows() == []


def test_unknown_mode_does_not_disable_enforcement(writer, monkeypatch):
    post, rows = writer
    monkeypatch.setenv("PII_GATE_MODE", "typo")
    assert post(f"card {CARD}").status_code == 422
    assert rows() == []
