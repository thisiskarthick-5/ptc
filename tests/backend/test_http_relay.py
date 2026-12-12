"""Unit tests for the HTTPS (port 443) email relay fallback when SMTP is blocked."""

from types import SimpleNamespace

from app.core.config import settings
from app.integrations.email.base import SMTPOutgoingMessage
from app.integrations.email.imap_smtp_adapter import StandardImapSmtpAdapter


def _build_adapter() -> StandardImapSmtpAdapter:
    return StandardImapSmtpAdapter(
        provider="gmail",
        imap_host="imap.gmail.com",
        imap_port=993,
        imap_security="ssl_tls",
        imap_username="test-account@example.com",
        imap_password="test-only-app-password",
        imap_folder="INBOX",
        smtp_host="smtp.gmail.com",
        smtp_port=465,
        smtp_security="ssl_tls",
        smtp_auth_method="password",
        smtp_username="test-account@example.com",
        smtp_password="test-only-app-password",
    )


def test_test_connection_uses_http_relay_when_smtp_unreachable(monkeypatch):
    adapter = _build_adapter()

    fake_imap = SimpleNamespace(
        capabilities=(b"IDLE",),
        select=lambda *a, **kw: ("OK", [b"5"]),
        status=lambda *a, **kw: ("OK", [b"INBOX (UIDNEXT 10)"]),
        logout=lambda: None,
    )
    monkeypatch.setattr(adapter, "_connect_imap", lambda: fake_imap)

    def _fail_smtp():
        raise OSError(101, "Network is unreachable")

    monkeypatch.setattr(adapter, "_connect_smtp", _fail_smtp)
    monkeypatch.setattr(settings, "BREVO_API_KEY", "test-brevo-key")
    monkeypatch.setattr(settings, "RESEND_API_KEY", "")
    monkeypatch.setattr(
        "app.integrations.email.imap_smtp_adapter.test_http_relay",
        lambda: (True, "HTTPS email relay ready (Brevo API, port 443)"),
    )

    res = adapter.test_connection()
    assert res.imap_ok is True
    assert res.smtp_ok is True
    assert "Brevo API" in res.smtp_message


def test_send_message_falls_back_to_http_relay_when_smtp_unreachable(monkeypatch):
    adapter = _build_adapter()

    def _fail_smtp():
        raise OSError(101, "Network is unreachable")

    monkeypatch.setattr(adapter, "_connect_smtp", _fail_smtp)
    monkeypatch.setattr(settings, "BREVO_API_KEY", "test-brevo-key")
    monkeypatch.setattr(settings, "RESEND_API_KEY", "")

    captured = {}

    def _fake_send(msg, message_id):
        captured["to"] = msg.recipient_email
        captured["from"] = msg.sender_email
        captured["message_id"] = message_id
        return "<brevo-123@brevo.com>", "250 OK: Sent via Brevo HTTPS API (port 443)"

    monkeypatch.setattr("app.integrations.email.imap_smtp_adapter.send_via_http_relay", _fake_send)

    msg = SMTPOutgoingMessage(
        sender_name="PTC",
        sender_email="test-account@example.com",
        recipient_email="buyer@example.com",
        cc_emails=[],
        subject="Quotation",
        body_text="Hello",
    )
    msg_id, status_msg = adapter.send_message(msg)
    assert msg_id == "<brevo-123@brevo.com>"
    assert "Brevo HTTPS API" in status_msg
    assert captured["to"] == "buyer@example.com"
    assert captured["from"] == "test-account@example.com"


def test_test_connection_uses_http_relay_when_smtp_connection_refused(monkeypatch):
    adapter = _build_adapter()
    fake_imap = SimpleNamespace(
        capabilities=(b"IDLE",),
        select=lambda *a, **kw: ("OK", [b"1"]),
        status=lambda *a, **kw: ("OK", [b"INBOX (UIDNEXT 2)"]),
        logout=lambda: None,
    )
    monkeypatch.setattr(adapter, "_connect_imap", lambda: fake_imap)

    def _refuse_smtp():
        raise ConnectionRefusedError(111, "Connection refused")

    monkeypatch.setattr(adapter, "_connect_smtp", _refuse_smtp)
    monkeypatch.setattr(settings, "BREVO_API_KEY", "test-brevo-key")
    monkeypatch.setattr(settings, "RESEND_API_KEY", "")
    monkeypatch.setattr(
        "app.integrations.email.imap_smtp_adapter.test_http_relay",
        lambda: (True, "HTTPS email relay ready (Brevo API, port 443)"),
    )

    result = adapter.test_connection()
    assert result.imap_ok is True
    assert result.smtp_ok is True
    assert "Direct SMTP blocked by host" in result.smtp_message
    assert "Brevo API" in result.smtp_message
