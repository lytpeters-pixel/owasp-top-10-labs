from contextlib import closing
from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import secrets
import sqlite3
import unittest

from owasp_lab import controls


class OwaspControlTests(unittest.TestCase):
    def test_a01_owner_authorization(self):
        self.assertTrue(controls.can_read_record("owner", "owner"))
        self.assertFalse(controls.can_read_record("reader", "owner"))
        self.assertFalse(controls.can_read_record("", ""))

    def test_a02_browser_baseline(self):
        headers = controls.response_headers()
        self.assertEqual(headers["X-Content-Type-Options"], "nosniff")
        self.assertIn("frame-ancestors 'none'", headers["Content-Security-Policy"])

    def test_a03_supply_chain_pin(self):
        approved = b"approved-fixture-release"
        pin = hashlib.sha256(approved).hexdigest()
        self.assertTrue(controls.artifact_matches_pin(approved, pin))
        self.assertFalse(controls.artifact_matches_pin(b"next-fixture-release", pin))

    def test_a04_private_response_requires_secure_transport(self):
        self.assertTrue(controls.allow_private_response("https"))
        self.assertFalse(controls.allow_private_response("http"))
        self.assertFalse(controls.allow_private_response(None))

    def test_a05_sqlite_parameter_binding_keeps_literals(self):
        title = "O'Brien's field guide"
        with closing(sqlite3.connect(":memory:")) as db:
            db.execute("CREATE TABLE records (title TEXT NOT NULL)")
            db.executemany("INSERT INTO records VALUES (?)", [(title,), ("Other",)])
            self.assertEqual(controls.find_title(db, title), [(title,)])
            self.assertEqual(controls.find_title(db, "O'Brien"), [])

    def test_a06_booking_design_enforces_caps(self):
        for amount, allowed in [(0, False), (1, True), (5, True), (6, False), (True, False)]:
            with self.subTest(amount=amount):
                self.assertEqual(controls.booking_size_allowed(amount), allowed)

    def test_a07_sessions_fail_closed_at_expiry_and_revocation(self):
        now = datetime(2026, 12, 1, tzinfo=timezone.utc)
        end = now + timedelta(minutes=10)
        self.assertTrue(controls.session_is_active(controls.Session("member", end), now))
        self.assertFalse(controls.session_is_active(controls.Session("member", now), now))
        self.assertFalse(controls.session_is_active(controls.Session("member", end, True), now))

    def test_a08_integrity_tag_covers_payload_bytes(self):
        key = secrets.token_bytes(32)
        message = b'{"state":"approved"}'
        tag = hmac.digest(key, message, "sha256")
        self.assertTrue(controls.has_valid_integrity_tag(message, tag, key))
        self.assertFalse(controls.has_valid_integrity_tag(b'{"state":"pending"}', tag, key))

    def test_a09_audit_and_alert_sinks_receive_minimal_fields(self):
        audit, alerts = [], []
        controls.record_denial(audit.append, alerts.append, "request-1")
        controls.record_denial(audit.append, alerts.append, "request-2", critical=True)
        self.assertEqual(len(audit), 2)
        self.assertEqual(alerts, [{"event": "authorization_denied", "request_id": "request-2"}])

    def test_a10_exception_maps_to_generic_error(self):
        def unavailable():
            raise OSError("internal catalog path")

        self.assertEqual(controls.catalog_response(lambda: ["demo"]), (200, {"items": ["demo"]}))
        self.assertEqual(controls.catalog_response(unavailable), (503, {"error": "catalog_unavailable"}))
