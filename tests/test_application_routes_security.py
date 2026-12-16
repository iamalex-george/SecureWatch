"""Flask client coverage for authentication, CSRF, and JSONL uploads."""

import io
import json
import re
import unittest
from unittest.mock import patch

from sqlalchemy import select, func
from werkzeug.security import generate_password_hash

from tests.regression_support import (
    assert_isolated_database,
    initialize_isolated_schema,
    safe_connection,
)
from database.models import log_imports, security_events
from modules.auth import is_safe_redirect


class ApplicationRouteSecurityTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from app import app

        cls.app = app

    def setUp(self):
        assert_isolated_database()
        initialize_isolated_schema()
        self.app.config.update(
            TESTING=True,
            AUTH_ENABLED=False,
            WTF_CSRF_ENABLED=False,
            MAX_CONTENT_LENGTH=5 * 1024 * 1024,
        )
        self.client = self.app.test_client()

    def _counts(self):
        connection = safe_connection()
        try:
            return (
                connection.execute(select(func.count()).select_from(security_events)).scalar_one(),
                connection.execute(select(func.count()).select_from(log_imports)).scalar_one(),
            )
        finally:
            connection.close()

    def test_core_read_routes_and_missing_record_responses(self):
        for path in ("/", "/events", "/alerts", "/incidents", "/about"):
            response = self.client.get(path)
            self.assertEqual(response.status_code, 200, path)
        for path in ("/events/9999", "/alerts/9999", "/incidents/9999", "/incidents/9999/assessment"):
            self.assertEqual(self.client.get(path).status_code, 404, path)

    def test_authentication_login_logout_and_redirect_validation(self):
        self.app.config.update(
            AUTH_ENABLED=True,
            DEMO_USERNAME="analyst",
            DEMO_PASSWORD_HASH=generate_password_hash("correct horse battery staple"),
        )
        response = self.client.get("/events")
        self.assertEqual(response.status_code, 302)
        self.assertIn("/login", response.headers["Location"])

        login_page = self.client.get("/login?next=%2Fevents")
        token = re.search(rb'name="csrf_token"[^>]*value="([^"]+)"', login_page.data)
        self.assertIsNotNone(token, "login form must carry a CSRF token")
        response = self.client.post(
            "/login?next=%2Fevents",
            data={"username": "analyst", "password": "wrong", "csrf_token": token.group(1).decode()},
        )
        self.assertEqual(response.status_code, 200)

        login_page = self.client.get("/login?next=%2Fevents")
        token = re.search(rb'name="csrf_token"[^>]*value="([^"]+)"', login_page.data).group(1).decode()
        response = self.client.post(
            "/login?next=%2Fevents",
            data={"username": "analyst", "password": "correct horse battery staple", "csrf_token": token},
        )
        self.assertEqual(response.status_code, 302)
        self.assertTrue(response.headers["Location"].endswith("/events"))
        self.assertEqual(self.client.get("/events").status_code, 200)

        # Logout is state-changing and POST-only; with CSRF disabled for this
        # focused auth workflow, verify session clearing and method handling.
        self.assertEqual(self.client.get("/logout").status_code, 405)
        self.assertEqual(self.client.post("/logout").status_code, 302)
        self.assertIn("/login", self.client.get("/events").headers["Location"])

    def test_login_requires_csrf_and_upload_post_rejects_missing_token(self):
        self.app.config.update(
            AUTH_ENABLED=True,
            DEMO_USERNAME="analyst",
            DEMO_PASSWORD_HASH=generate_password_hash("test-password"),
            WTF_CSRF_ENABLED=True,
        )
        self.client.get("/login")  # establish session/cookie
        response = self.client.post("/login", data={"username": "analyst", "password": "test-password"})
        self.assertEqual(response.status_code, 400)
        self.assertEqual(self.client.post("/logout").status_code, 400)

        self.app.config["AUTH_ENABLED"] = False
        response = self.client.post(
            "/events/upload",
            data={"log_file": (io.BytesIO(b"{}\n"), "events.jsonl")},
            content_type="multipart/form-data",
        )
        self.assertEqual(response.status_code, 400)
        self.assertEqual(self._counts(), (0, 0))

    def test_upload_valid_duplicate_partial_and_rejected_files(self):
        valid = json.dumps({"timestamp": "2025-01-01T00:00:00Z", "event_type": "other"}).encode() + b"\n"
        response = self.client.post(
            "/events/upload",
            data={"log_file": (io.BytesIO(valid), "valid.jsonl")},
            content_type="multipart/form-data",
            follow_redirects=True,
        )
        self.assertEqual(response.status_code, 200)
        self.assertEqual(self._counts(), (1, 1))

        self.client.post(
            "/events/upload",
            data={"log_file": (io.BytesIO(valid), "duplicate.jsonl")},
            content_type="multipart/form-data",
            follow_redirects=True,
        )
        self.assertEqual(self._counts(), (1, 1))

        partial = valid + b"not-json\n"
        self.client.post(
            "/events/upload",
            data={"log_file": (io.BytesIO(partial), "partial.jsonl")},
            content_type="multipart/form-data",
        )
        self.assertEqual(self._counts(), (2, 2))

        self.client.post(
            "/events/upload",
            data={"log_file": (io.BytesIO(valid), "payload.txt")},
            content_type="multipart/form-data",
        )
        self.assertEqual(self._counts(), (2, 2))

    def test_redirect_allowlist_rejects_external_and_protocol_relative_targets(self):
        self.assertTrue(is_safe_redirect("/events"))
        for target in ("https://evil.example/", "//evil.example/", "javascript:alert(1)", "events"):
            self.assertFalse(is_safe_redirect(target), target)

    def test_upload_size_limit_and_generic_unexpected_error_response(self):
        self.app.config["MAX_CONTENT_LENGTH"] = 128
        oversized = self.client.post(
            "/events/upload",
            data={"log_file": (io.BytesIO(b"x" * 1024), "large.jsonl")},
            content_type="multipart/form-data",
        )
        self.assertEqual(oversized.status_code, 302)
        self.assertTrue(oversized.headers["Location"].endswith("/events"))
        self.app.config["MAX_CONTENT_LENGTH"] = 5 * 1024 * 1024

        with patch("app.LogProcessor.process_content", side_effect=RuntimeError("private exception detail")):
            response = self.client.post(
                "/events/upload",
                data={"log_file": (io.BytesIO(b'{"timestamp":"2025-01-01T00:00:00Z"}\n'), "failure.jsonl")},
                content_type="multipart/form-data",
                follow_redirects=True,
            )
        self.assertEqual(response.status_code, 200)
        self.assertNotIn(b"private exception detail", response.data)
        self.assertEqual(self._counts(), (0, 0))


if __name__ == "__main__":
    unittest.main()
