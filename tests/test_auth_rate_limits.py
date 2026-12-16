"""Cross-connection login admission and cooldown regression tests."""

from concurrent.futures import ThreadPoolExecutor
from queue import Queue
from threading import Event
import unittest
from unittest.mock import patch

from flask import Flask
from sqlalchemy import select, update
from werkzeug.security import generate_password_hash

from tests.regression_support import (
    assert_isolated_database,
    initialize_isolated_schema,
    safe_connection,
)
from database.models import (
    login_rate_limit_reservations,
    login_rate_limits,
)
from modules.auth import auth_bp


PASSWORD = "correct horse battery staple"
APP_SECRET = "isolated-throttle-test-secret"


def _application(name, password_hash):
    app = Flask(name)
    app.secret_key = APP_SECRET
    app.config.update(
        TESTING=True,
        AUTH_ENABLED=True,
        DEMO_USERNAME="analyst",
        DEMO_PASSWORD_HASH=password_hash,
        WTF_CSRF_ENABLED=False,
    )
    # The isolated test app does not install Flask-WTF, while the shared login
    # template expects the app-wide CSRF helper supplied by the real factory.
    app.jinja_env.globals["csrf_token"] = lambda: "test-csrf-token"
    app.register_blueprint(auth_bp)
    app.add_url_rule("/", "home", lambda: "home")
    return app


class LoginRateLimitTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.password_hash = generate_password_hash(PASSWORD)

    def setUp(self):
        assert_isolated_database()
        initialize_isolated_schema()
        self.app = _application("login-rate-limit-test", self.password_hash)
        self.second_app = _application(
            "login-rate-limit-second-instance", self.password_hash
        )

    def _post_login(self, app=None, *, password="wrong", remote_addr="127.0.0.1"):
        app = app or self.app
        with app.test_client() as client:
            return client.post(
                "/login",
                data={"username": "analyst", "password": password},
                environ_overrides={"REMOTE_ADDR": remote_addr},
            )

    def _state(self):
        with safe_connection() as connection:
            state = connection.execute(select(login_rate_limits)).mappings().all()
            reservations = connection.execute(
                select(login_rate_limit_reservations)
            ).mappings().all()
        return state, reservations

    def _wait_for_hashes(self, entered, expected):
        for _ in range(expected):
            try:
                entered.get(timeout=5)
            except Exception as error:
                self.fail(f"Only {expected - _} password checks reached the barrier: {error}")

    def test_five_simultaneous_failures_reserve_slots_and_sixth_is_denied(self):
        entered = Queue()
        release = Event()
        calls = []

        def paused_failure(_hash, _password):
            calls.append(_password)
            entered.put(_password)
            if not release.wait(timeout=10):
                raise TimeoutError("test did not release password verification")
            return False

        with patch("modules.auth.check_password_hash", side_effect=paused_failure):
            with ThreadPoolExecutor(max_workers=5) as pool:
                futures = [
                    pool.submit(
                        self._post_login,
                        self.app if index % 2 == 0 else self.second_app,
                    )
                    for index in range(5)
                ]
                self._wait_for_hashes(entered, 5)

                sixth = self._post_login(password=PASSWORD)
                self.assertEqual(sixth.status_code, 200)
                self.assertEqual(len(calls), 5)
                self.assertIn(b"Invalid username or password.", sixth.data)

                release.set()
                responses = [future.result(timeout=10) for future in futures]

        self.assertTrue(all(response.status_code == 200 for response in responses))
        self.assertEqual(len(calls), 5)
        state, reservations = self._state()
        self.assertEqual(len(state), 1)
        self.assertEqual(state[0]["failed_attempts"], 5)
        self.assertIsNotNone(state[0]["cooldown_until"])
        self.assertEqual(reservations, [])

        with patch("modules.auth.check_password_hash") as verify:
            limited = self._post_login(password=PASSWORD)
        self.assertEqual(limited.status_code, 200)
        verify.assert_not_called()

    def test_success_racing_with_failed_attempts_preserves_other_reservations(self):
        entered = Queue()
        release = Event()
        checked = []

        def paused_hash(_hash, password):
            checked.append(password)
            entered.put(password)
            if not release.wait(timeout=10):
                raise TimeoutError("test did not release password verification")
            return password == PASSWORD

        with patch("modules.auth.check_password_hash", side_effect=paused_hash):
            with ThreadPoolExecutor(max_workers=5) as pool:
                futures = [
                    pool.submit(self._post_login, self.app, password="bad")
                    for _ in range(4)
                ]
                futures.append(
                    pool.submit(self._post_login, self.second_app, password=PASSWORD)
                )
                self._wait_for_hashes(entered, 5)

                denied = self._post_login(password=PASSWORD)
                self.assertEqual(denied.status_code, 200)
                self.assertEqual(len(checked), 5)
                release.set()
                responses = [future.result(timeout=10) for future in futures]

        self.assertEqual(sum(response.status_code == 302 for response in responses), 1)
        self.assertEqual(sum(response.status_code == 200 for response in responses), 4)
        state, reservations = self._state()
        self.assertEqual(len(state), 1)
        self.assertLessEqual(state[0]["failed_attempts"], 4)
        self.assertEqual(reservations, [])

    def test_cooldown_expiry_reopens_only_five_concurrent_slots(self):
        for _ in range(5):
            self._post_login()
        state, _reservations = self._state()
        self.assertIsNotNone(state[0]["cooldown_until"])

        with safe_connection() as connection:
            with connection.begin():
                connection.execute(
                    update(login_rate_limits).values(
                        cooldown_until="2000-01-01T00:00:00.000000Z"
                    )
                )

        entered = Queue()
        release = Event()

        def paused_failure(_hash, _password):
            entered.put(True)
            if not release.wait(timeout=10):
                raise TimeoutError("test did not release password verification")
            return False

        with patch("modules.auth.check_password_hash", side_effect=paused_failure):
            with ThreadPoolExecutor(max_workers=5) as pool:
                futures = [
                    pool.submit(
                        self._post_login,
                        self.app if index % 2 == 0 else self.second_app,
                    )
                    for index in range(5)
                ]
                self._wait_for_hashes(entered, 5)
                sixth = self._post_login(password=PASSWORD)
                self.assertEqual(sixth.status_code, 200)
                release.set()
                responses = [future.result(timeout=10) for future in futures]

        self.assertTrue(all(response.status_code == 200 for response in responses))
        state, reservations = self._state()
        self.assertEqual(state[0]["failed_attempts"], 5)
        self.assertIsNotNone(state[0]["cooldown_until"])
        self.assertEqual(reservations, [])

    def test_success_after_expired_cooldown_clears_failure_state(self):
        for _ in range(5):
            self._post_login()
        with safe_connection() as connection:
            with connection.begin():
                connection.execute(
                    update(login_rate_limits).values(
                        cooldown_until="2000-01-01T00:00:00.000000Z"
                    )
                )

        failure = self._post_login(password="still-wrong")
        self.assertEqual(failure.status_code, 200)
        state, _reservations = self._state()
        self.assertEqual(state[0]["failed_attempts"], 1)

        success = self._post_login(password=PASSWORD)
        self.assertEqual(success.status_code, 302)
        state, reservations = self._state()
        self.assertEqual(state[0]["failed_attempts"], 0)
        self.assertIsNone(state[0]["cooldown_until"])
        self.assertEqual(reservations, [])


if __name__ == "__main__":
    unittest.main()
