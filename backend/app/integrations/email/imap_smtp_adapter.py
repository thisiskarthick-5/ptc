"""IMAP & SMTP provider adapter using Python imaplib and smtplib with SSL/STARTTLS & XOAUTH2."""

import base64
import imaplib
import logging
import select
import smtplib
import socket
import ssl
from email.message import EmailMessage
from email.utils import formataddr, make_msgid
from typing import List, Optional, Tuple

from app.integrations.email.base import (
    ConnectionTestResult,
    EmailProviderAdapter,
    ParsedEmail,
    SMTPOutgoingMessage,
)
from app.integrations.email.http_relay import (
    has_http_relay_configured,
    send_via_http_relay,
    test_http_relay,
)
from app.integrations.email.parser import parse_raw_email

logger = logging.getLogger("maildesk.email.adapter")


def _is_smtp_transport_error(exc: Exception) -> bool:
    """Return whether direct SMTP failed before authentication due to a transport problem."""
    if isinstance(exc, (OSError, TimeoutError, smtplib.SMTPConnectError)):
        return True
    error_number = getattr(exc, "errno", None)
    return error_number in {
        socket.ECONNREFUSED,
        socket.ECONNRESET,
        socket.ETIMEDOUT,
        socket.ENETUNREACH,
        socket.EHOSTUNREACH,
    }


def _create_ipv4_socket(host: str, port: int, timeout: int) -> socket.socket:
    """Connect preferring IPv4 (AF_INET) so Docker/Render containers without IPv6 routing never fail with Errno 101."""
    try:
        infos = socket.getaddrinfo(host, port, socket.AF_INET, socket.SOCK_STREAM)
        if infos:
            af, socktype, proto, _, sa = infos[0]
            sock = socket.socket(af, socktype, proto)
            sock.settimeout(timeout)
            sock.connect(sa)
            return sock
    except OSError:
        pass
    return socket.create_connection((host, port), timeout)


class _IPv4IMAP4(imaplib.IMAP4):
    def _create_socket(self, timeout):
        return _create_ipv4_socket(self.host, self.port, timeout or 12)


class _IPv4IMAP4_SSL(imaplib.IMAP4_SSL):
    def _create_socket(self, timeout):
        sock = _create_ipv4_socket(self.host, self.port, timeout or 12)
        return self.ssl_context.wrap_socket(sock, server_hostname=self.host)


class _IPv4SMTP(smtplib.SMTP):
    def _get_socket(self, host, port, timeout):
        return _create_ipv4_socket(host, port, timeout or 12)


class _IPv4SMTP_SSL(smtplib.SMTP_SSL):
    def _get_socket(self, host, port, timeout):
        sock = _create_ipv4_socket(host, port, timeout or 12)
        return self.context.wrap_socket(sock, server_hostname=host)


def _normalize_password(provider: str, password: Optional[str]) -> Optional[str]:
    if not password:
        return password
    stripped = password.strip()
    if provider == "gmail":
        no_spaces = stripped.replace(" ", "")
        if len(no_spaces) == 16 and no_spaces.isalnum():
            return no_spaces
    return stripped


class StandardImapSmtpAdapter(EmailProviderAdapter):
    """Unified IMAP/SMTP adapter supporting Gmail, Microsoft 365, and custom IMAP/SMTP domains."""

    def __init__(
        self,
        provider: str,
        imap_host: str,
        imap_port: int,
        imap_security: str,
        imap_username: str,
        imap_password: Optional[str],
        imap_folder: str,
        smtp_host: str,
        smtp_port: int,
        smtp_security: str,
        smtp_auth_method: str,
        smtp_username: str,
        smtp_password: Optional[str],
        oauth_access_token: Optional[str] = None,
        timeout: int = 12,
    ) -> None:
        self.provider = provider
        self.imap_host = imap_host.strip()
        self.imap_port = imap_port
        self.imap_security = imap_security
        self.imap_username = imap_username.strip()
        self.imap_password = _normalize_password(provider, imap_password)
        self.imap_folder = (imap_folder or "INBOX").strip()

        self.smtp_host = smtp_host.strip()
        self.smtp_port = smtp_port
        self.smtp_security = smtp_security
        self.smtp_auth_method = smtp_auth_method
        self.smtp_username = smtp_username.strip()
        self.smtp_password = _normalize_password(provider, smtp_password)
        self.oauth_access_token = oauth_access_token.strip() if oauth_access_token else None
        self.timeout = timeout

    def _xoauth2_string(self, username: str, token: str) -> str:
        auth_string = f"user={username}\x01auth=Bearer {token}\x01\x01"
        return auth_string

    def _connect_imap(self) -> imaplib.IMAP4:
        ctx = ssl.create_default_context()
        if self.imap_security == "ssl_tls":
            client = _IPv4IMAP4_SSL(self.imap_host, self.imap_port, ssl_context=ctx, timeout=self.timeout)
        else:
            client = _IPv4IMAP4(self.imap_host, self.imap_port, timeout=self.timeout)
            if self.imap_security == "starttls":
                client.starttls(ssl_context=ctx)

        if self.smtp_auth_method == "oauth2" and self.oauth_access_token:
            auth_str = self._xoauth2_string(self.imap_username, self.oauth_access_token)
            client.authenticate("XOAUTH2", lambda _x: auth_str.encode("utf-8"))
        else:
            if not self.imap_password:
                raise ValueError("IMAP password or app password is required")
            client.login(self.imap_username, self.imap_password)
        return client

    def _connect_smtp(self) -> smtplib.SMTP:
        ctx = ssl.create_default_context()
        if self.smtp_security == "ssl_tls":
            server = _IPv4SMTP_SSL(self.smtp_host, self.smtp_port, context=ctx, timeout=self.timeout)
        else:
            server = _IPv4SMTP(self.smtp_host, self.smtp_port, timeout=self.timeout)
            server.ehlo()
            if self.smtp_security == "starttls":
                server.starttls(context=ctx)
                server.ehlo()

        if self.smtp_auth_method == "oauth2" and self.oauth_access_token:
            auth_bytes = self._xoauth2_string(self.smtp_username, self.oauth_access_token).encode("utf-8")
            b64_auth = base64.b64encode(auth_bytes).decode("ascii")
            code, resp = server.docmd("AUTH", f"XOAUTH2 {b64_auth}")
            if code != 235:
                raise smtplib.SMTPAuthenticationError(code, resp)
        else:
            if not self.smtp_password:
                raise ValueError("SMTP password or app password is required")
            server.login(self.smtp_username, self.smtp_password)
        return server

    def test_connection(self) -> ConnectionTestResult:
        imap_ok = False
        smtp_ok = False
        imap_message = ""
        smtp_message = ""
        idle_supported = False
        msg_count: Optional[int] = None
        latest_uid = 0

        try:
            imap = self._connect_imap()
            try:
                caps = getattr(imap, "capabilities", ()) or ()
                idle_supported = any(str(c).upper() == "IDLE" for c in caps)
                status_sel, data = imap.select(self.imap_folder, readonly=True)
                if status_sel == "OK" and data and data[0]:
                    try:
                        msg_count = int(data[0])
                    except ValueError:
                        msg_count = None
                try:
                    st_typ, st_data = imap.status(self.imap_folder, "(UIDNEXT)")
                    if st_typ == "OK" and st_data and st_data[0]:
                        decoded_st = st_data[0].decode("utf-8", errors="ignore")
                        import re
                        m_uid = re.search(r"UIDNEXT\s+(\d+)", decoded_st, flags=re.IGNORECASE)
                        if m_uid:
                            latest_uid = max(0, int(m_uid.group(1)) - 1)
                except Exception:
                    pass
                imap_ok = True
                imap_message = f"IMAP connected ({self.imap_host}:{self.imap_port}, folder={self.imap_folder})"
            finally:
                try:
                    imap.logout()
                except Exception:
                    pass
        except Exception as exc:
            err_s = str(exc)
            if "AUTHENTICATIONFAILED" in err_s.upper() and self.provider == "gmail":
                imap_message = (
                    f"IMAP connection failed: {err_s} "
                    "(Gmail requires a 16-character Google App Password, not your regular Gmail password)"
                )
            else:
                imap_message = f"IMAP connection failed: {err_s}"

        try:
            smtp = self._connect_smtp()
            try:
                smtp.noop()
                smtp_ok = True
                smtp_message = f"SMTP authenticated ({self.smtp_host}:{self.smtp_port})"
            finally:
                try:
                    smtp.quit()
                except Exception:
                    pass
        except Exception as exc:
            err_s = str(exc)
            if _is_smtp_transport_error(exc):
                if has_http_relay_configured():
                    relay_ok, relay_msg = test_http_relay()
                    smtp_ok = relay_ok
                    smtp_message = f"Direct SMTP blocked by host ({err_s}); {relay_msg}"
                else:
                    smtp_message = (
                        f"SMTP connection failed: {err_s} "
                        "(Your hosting provider may block outbound SMTP ports 465/587 on free tiers, e.g. Render Free. "
                        "Set BREVO_API_KEY or RESEND_API_KEY to send via HTTPS port 443 instead.)"
                    )
            elif "535" in err_s and self.provider == "gmail":
                smtp_message = f"SMTP connection failed: {err_s} (Use a 16-character Google App Password)"
            else:
                smtp_message = f"SMTP connection failed: {err_s}"

        return ConnectionTestResult(
            imap_ok=imap_ok,
            smtp_ok=smtp_ok,
            imap_message=imap_message,
            smtp_message=smtp_message,
            imap_idle_supported=idle_supported,
            mailbox_messages_count=msg_count,
            latest_uid=latest_uid,
        )

    def fetch_new_messages(self, last_uid: int = 0, limit: int = 50) -> Tuple[List[ParsedEmail], int]:
        """Incrementally fetch only emails with UID > last_uid to avoid reprocessing the mailbox."""
        parsed_messages: List[ParsedEmail] = []
        highest_uid = last_uid

        imap = self._connect_imap()
        try:
            status_sel, _ = imap.select(self.imap_folder, readonly=True)
            if status_sel != "OK":
                raise RuntimeError(f"Unable to open IMAP folder '{self.imap_folder}'")

            search_criterion = f"UID {last_uid + 1}:*" if last_uid > 0 else "ALL"
            typ, data = imap.uid("search", None, search_criterion)
            if typ != "OK" or not data or not data[0]:
                return [], highest_uid

            raw_uids = [int(u) for u in data[0].split() if int(u) > last_uid]
            if not raw_uids:
                return [], highest_uid

            # Process newest slice up to limit
            target_uids = raw_uids[:limit]
            for uid in target_uids:
                typ_f, msg_data = imap.uid("fetch", str(uid), "(RFC822)")
                if typ_f != "OK" or not msg_data:
                    continue
                raw_bytes = None
                for item in msg_data:
                    if isinstance(item, tuple) and len(item) >= 2:
                        raw_bytes = item[1]
                        break
                if raw_bytes:
                    parsed = parse_raw_email(raw_bytes, imap_uid=uid)
                    parsed_messages.append(parsed)
                    if uid > highest_uid:
                        highest_uid = uid
        finally:
            try:
                imap.logout()
            except Exception:
                pass

        return parsed_messages, highest_uid

    def wait_for_new_mail_idle(self, timeout_seconds: int = 20) -> bool:
        """
        Use IMAP IDLE to wake up immediately when the mail server pushes an EXISTS event.
        Returns True if new mail event was signaled, False on timeout or unsupported IDLE.
        """
        imap = self._connect_imap()
        try:
            caps = getattr(imap, "capabilities", ()) or ()
            if not any(str(c).upper() == "IDLE" for c in caps):
                return False

            typ, _ = imap.select(self.imap_folder, readonly=True)
            if typ != "OK":
                return False

            tag = imap._new_tag().decode("ascii")
            imap.send(f"{tag} IDLE\r\n".encode("ascii"))
            # Read continuation "+ idling"
            imap.readline()

            sock = imap.socket()
            new_mail = False
            readable, _, _ = select.select([sock], [], [], timeout_seconds)
            if readable:
                line = imap.readline().decode("utf-8", errors="ignore")
                if "EXISTS" in line.upper() or "RECENT" in line.upper():
                    new_mail = True

            try:
                imap.send(b"DONE\r\n")
                imap.readline()
            except Exception:
                pass
            return new_mail
        finally:
            try:
                imap.logout()
            except Exception:
                pass

    def send_message(self, msg: SMTPOutgoingMessage) -> Tuple[str, str]:
        email_msg = EmailMessage()
        domain = msg.sender_email.split("@")[-1] if "@" in msg.sender_email else "maildesk.local"
        generated_message_id = make_msgid(domain=domain)

        email_msg["Message-ID"] = generated_message_id
        email_msg["From"] = formataddr((msg.sender_name, msg.sender_email))
        email_msg["To"] = msg.recipient_email
        if msg.cc_emails:
            email_msg["Cc"] = ", ".join(msg.cc_emails)
        email_msg["Subject"] = msg.subject

        if msg.in_reply_to:
            email_msg["In-Reply-To"] = msg.in_reply_to
        if msg.references:
            email_msg["References"] = " ".join(msg.references)
        elif msg.in_reply_to:
            email_msg["References"] = msg.in_reply_to

        if msg.is_auto_reply:
            email_msg["Auto-Submitted"] = "auto-replied"
            email_msg["Precedence"] = "auto_reply"
            email_msg["X-Auto-Response-Suppress"] = "All"

        email_msg.set_content(msg.body_text)
        if msg.body_html:
            email_msg.add_alternative(msg.body_html, subtype="html")

        try:
            smtp = self._connect_smtp()
        except (OSError, TimeoutError, smtplib.SMTPConnectError) as exc:
            if has_http_relay_configured():
                logger.warning("Direct SMTP unreachable (%s); falling back to HTTPS email relay", exc)
                return send_via_http_relay(msg, generated_message_id)
            raise

        try:
            refused = smtp.send_message(email_msg)
            if refused:
                raise RuntimeError(f"SMTP refused recipients: {refused}")
            return generated_message_id, "250 OK: Message accepted by SMTP server"
        finally:
            try:
                smtp.quit()
            except Exception:
                pass
