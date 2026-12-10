"""Focused security controls for a synthetic web application."""

from dataclasses import dataclass
from datetime import datetime
import hashlib
import hmac

MAX_INVITEES = 5


@dataclass(frozen=True)
class Session:
    subject: str
    expires_at: datetime
    revoked: bool = False


def can_read_record(subject, owner):
    return bool(subject) and subject == owner


def response_headers():
    return {
        "Content-Type": "text/html; charset=utf-8",
        "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'",
        "X-Content-Type-Options": "nosniff",
    }


def artifact_matches_pin(data, approved_digest):
    actual = hashlib.sha256(data).hexdigest()
    return hmac.compare_digest(actual, approved_digest)


def allow_private_response(trusted_scheme):
    return trusted_scheme == "https"


def find_title(connection, title):
    return connection.execute("SELECT title FROM records WHERE title = ?", (title,)).fetchall()


def booking_size_allowed(guests):
    return type(guests) is int and 1 <= guests <= MAX_INVITEES


def session_is_active(session, now):
    return bool(session.subject) and not session.revoked and now < session.expires_at


def has_valid_integrity_tag(data, tag, signing_key):
    expected = hmac.digest(signing_key, data, "sha256")
    return hmac.compare_digest(expected, tag)


def record_denial(audit_sink, alert_sink, request_id, critical=False):
    event = {"event": "authorization_denied", "request_id": request_id}
    audit_sink(event)
    if critical:
        alert_sink(event.copy())


def catalog_response(lookup):
    try:
        return 200, {"items": lookup()}
    except OSError:
        return 503, {"error": "catalog_unavailable"}
