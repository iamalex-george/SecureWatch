"""Production environment and WSGI import guard tests."""

import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from werkzeug.security import generate_password_hash


PROJECT_ROOT = Path(__file__).resolve().parents[1]
TEST_DATABASE_URL = (
    "postgresql+psycopg://TEST_USER:TEST_PASSWORD@127.0.0.1/"
    "securewatch_test_config_only"
)
TEST_PASSWORD_HASH = generate_password_hash(
    "test-only-password", method="pbkdf2:sha256:1000000"
)
STRONG_SCRYPT_HASH = generate_password_hash("test-only-password")


def _environment(directory, *, production=False):
    env = os.environ.copy()
    for name in (
        "DATABASE_URL",
        "SECUREWATCH_ENV",
        "SECUREWATCH_SECRET_KEY",
        "SECUREWATCH_DEBUG",
        "SECUREWATCH_AUTH_ENABLED",
        "SECUREWATCH_DEMO_USERNAME",
        "SECUREWATCH_DEMO_PASSWORD_HASH",
        "SECUREWATCH_HTTPS_ONLY",
        "SECUREWATCH_MAX_CONTENT_LENGTH",
        "SECUREWATCH_DATABASE_SSLMODE",
        "SECUREWATCH_TRUSTED_PROXY_HOPS",
    ):
        env.pop(name, None)
    env["SECUREWATCH_SQLITE_PATH"] = str(Path(directory) / "never-opened.db")
    env["SECUREWATCH_SECRET_KEY"] = "test-only-session-secret-do-not-use"
    if production:
        env.update({
            "SECUREWATCH_ENV": "production",
            "DATABASE_URL": TEST_DATABASE_URL,
            "SECUREWATCH_SECRET_KEY": "test-only-session-secret-long-enough-0123456789",
            "SECUREWATCH_DEBUG": "false",
            "SECUREWATCH_AUTH_ENABLED": "true",
            "SECUREWATCH_DEMO_USERNAME": "test-analyst",
            "SECUREWATCH_DEMO_PASSWORD_HASH": TEST_PASSWORD_HASH,
            "SECUREWATCH_HTTPS_ONLY": "true",
            # Test fixture only; the Render hop count must be verified on-host.
            "SECUREWATCH_TRUSTED_PROXY_HOPS": "2",
        })
    return env


def _run(code, env):
    return subprocess.run(
        [sys.executable, "-c", code],
        cwd=PROJECT_ROOT,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )


class ProductionConfigurationTests(unittest.TestCase):
    def test_local_defaults_remain_development_friendly(self):
        with tempfile.TemporaryDirectory(prefix="securewatch-local-config-") as directory:
            result = _run(
                "import config; assert config.SECUREWATCH_ENV == 'development'; "
                "assert config.DEBUG is False; assert config.AUTH_ENABLED is False; "
                "assert config.SESSION_COOKIE_SECURE is False; "
                "assert config.TRUSTED_PROXY_HOPS == 0; "
                "assert config.MAX_CONTENT_LENGTH == 5 * 1024 * 1024",
                _environment(directory),
            )
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_production_wsgi_import_uses_secure_required_configuration(self):
        with tempfile.TemporaryDirectory(prefix="securewatch-prod-wsgi-") as directory:
            env = _environment(directory, production=True)
            result = _run(
                "from app import app; assert app.import_name == 'app'; "
                "assert app.config['DEBUG'] is False; "
                "assert app.config['AUTH_ENABLED'] is True; "
                "assert app.config['SESSION_COOKIE_SECURE'] is True; "
                "assert app.config['SESSION_COOKIE_HTTPONLY'] is True; "
                "assert app.config['SESSION_COOKIE_SAMESITE'] == 'Lax'; "
                "assert app.config['MAX_CONTENT_LENGTH'] == 5 * 1024 * 1024; "
                "print('WSGI application import passed')",
                env,
            )
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertIn("WSGI application import passed", result.stdout)

    def test_production_rejects_missing_security_and_database_requirements(self):
        cases = (
            ("secret", "SECUREWATCH_SECRET_KEY"),
            ("database", "DATABASE_URL"),
            ("authentication", "SECUREWATCH_AUTH_ENABLED"),
            ("username", "SECUREWATCH_DEMO_USERNAME"),
            ("password_hash", "SECUREWATCH_DEMO_PASSWORD_HASH"),
            ("https_cookie", "SECUREWATCH_HTTPS_ONLY"),
            ("trusted_proxy", "SECUREWATCH_TRUSTED_PROXY_HOPS"),
        )
        for label, variable in cases:
            with self.subTest(label=label), tempfile.TemporaryDirectory(
                prefix="securewatch-prod-missing-"
            ) as directory:
                env = _environment(directory, production=True)
                env.pop(variable, None)
                result = _run("import config", env)
                self.assertNotEqual(result.returncode, 0)
                self.assertNotIn(
                    "test-only-session-secret-long-enough-0123456789",
                    result.stdout + result.stderr,
                )

    def test_production_rejects_malformed_or_unsupported_password_hashes(self):
        malformed_hashes = (
            "",
            "not-a-password-hash",
            "unsupported$salt$0123456789abcdef",
            "pbkdf2:sha256:1000$salt$0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            "md5$salt$0123456789abcdef0123456789abcdef",
            "pbkdf2:sha256:invalid$salt$0123456789abcdef",
            "pbkdf2:sha256:1000$salt$not-hex",
        )
        for password_hash in malformed_hashes:
            with self.subTest(password_hash="[redacted]"), tempfile.TemporaryDirectory(
                prefix="securewatch-prod-invalid-hash-"
            ) as directory:
                env = _environment(directory, production=True)
                env["SECUREWATCH_DEMO_PASSWORD_HASH"] = password_hash
                result = _run("import config", env)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("SECUREWATCH_DEMO_PASSWORD_HASH", result.stderr)
                if password_hash:
                    self.assertNotIn(password_hash, result.stdout + result.stderr)

    def test_production_accepts_a_valid_werkzeug_password_hash(self):
        with tempfile.TemporaryDirectory(prefix="securewatch-prod-valid-hash-") as directory:
            env = _environment(directory, production=True)
            result = _run("import config", env)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_production_accepts_strong_scrypt_hash(self):
        with tempfile.TemporaryDirectory(prefix="securewatch-prod-scrypt-hash-") as directory:
            env = _environment(directory, production=True)
            env["SECUREWATCH_DEMO_PASSWORD_HASH"] = STRONG_SCRYPT_HASH
            result = _run("import config", env)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_production_rejects_debug_insecure_database_and_short_secret(self):
        cases = (
            {"SECUREWATCH_DEBUG": "true"},
            {"SECUREWATCH_HTTPS_ONLY": "false"},
            {"DATABASE_URL": "sqlite:///not-a-production-database.db"},
            {"SECUREWATCH_DATABASE_SSLMODE": "disable"},
            {"SECUREWATCH_SECRET_KEY": "too-short"},
        )
        for override in cases:
            with self.subTest(setting=tuple(override)), tempfile.TemporaryDirectory(
                prefix="securewatch-prod-invalid-"
            ) as directory:
                env = _environment(directory, production=True)
                env.update(override)
                result = _run("import config", env)
                self.assertNotEqual(result.returncode, 0)

    def test_upload_limit_is_configurable_and_validated(self):
        with tempfile.TemporaryDirectory(prefix="securewatch-upload-config-") as directory:
            env = _environment(directory)
            env["SECUREWATCH_MAX_CONTENT_LENGTH"] = "1048576"
            accepted = _run(
                "import config; assert config.MAX_CONTENT_LENGTH == 1048576", env
            )
            self.assertEqual(accepted.returncode, 0, accepted.stdout + accepted.stderr)

            for invalid in ("zero", "0", "-1"):
                with self.subTest(value=invalid):
                    invalid_env = dict(env)
                    invalid_env["SECUREWATCH_MAX_CONTENT_LENGTH"] = invalid
                    rejected = _run("import config", invalid_env)
                    self.assertNotEqual(rejected.returncode, 0)

    def test_boolean_environment_values_reject_typos(self):
        with tempfile.TemporaryDirectory(prefix="securewatch-bool-config-") as directory:
            env = _environment(directory)
            env["SECUREWATCH_DEBUG"] = "ture"
            result = _run("import config", env)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("SECUREWATCH_DEBUG", result.stderr)


if __name__ == "__main__":
    unittest.main()
