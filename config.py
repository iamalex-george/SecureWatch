import hashlib
import os
from datetime import timedelta
from sqlalchemy.engine import make_url
from werkzeug.security import check_password_hash

from database.settings import (
    DATABASE_BACKEND,
    DATABASE_CONNECT_TIMEOUT,
    DATABASE_DIR,
    DATABASE_PATH,
    DATABASE_PREPARE_THRESHOLD,
    DATABASE_SSLMODE,
    DATABASE_URL,
    DATABASE_URL_CONFIGURED,
)


# Main project directory
BASE_DIR = os.path.abspath(os.path.dirname(__file__))


# Log data directory
DATA_DIR = os.path.join(BASE_DIR, "data")
SAMPLE_LOG_DIR = os.path.join(DATA_DIR, "sample_logs")


# Report storage directory
REPORT_DIR = os.path.join(BASE_DIR, "reports")


# Flask application settings
SECUREWATCH_ENV = os.environ.get("SECUREWATCH_ENV", "development").strip().lower()
if SECUREWATCH_ENV not in {"development", "test", "production"}:
    raise RuntimeError(
        "SECUREWATCH_ENV must be development, test, or production."
    )

IS_PRODUCTION = SECUREWATCH_ENV == "production"


def _environment_bool(name, default):
    """Parse a boolean environment setting without silently accepting typos."""
    raw_value = os.environ.get(name, default)
    normalized = str(raw_value).strip().lower()
    if normalized in {"1", "true", "yes", "on"}:
        return True
    if normalized in {"0", "false", "no", "off"}:
        return False
    raise RuntimeError(f"{name} must be set to a boolean value.")


SECRET_KEY = os.environ.get("SECUREWATCH_SECRET_KEY")

if not SECRET_KEY:
    raise RuntimeError(
        "SECUREWATCH_SECRET_KEY environment variable is required."
    )

DEBUG = _environment_bool("SECUREWATCH_DEBUG", "False")


# Single demo account authentication
AUTH_ENABLED = _environment_bool("SECUREWATCH_AUTH_ENABLED", "False")

DEMO_USERNAME = os.environ.get("SECUREWATCH_DEMO_USERNAME", "")
DEMO_PASSWORD_HASH = os.environ.get("SECUREWATCH_DEMO_PASSWORD_HASH", "")


def _validate_password_hash(password_hash):
    """Reject malformed, unsupported, or weak Werkzeug hashes safely."""
    try:
        components = password_hash.split("$", 2)
        if len(components) != 3 or not all(components):
            raise ValueError("password hash must have method, salt, and digest")
        method_parts = components[0].split(":")
        method = method_parts[0]
        digest = components[2]
        if len(components[1]) < 8 or not components[1].isascii():
            raise ValueError("password hash salt is invalid")
        if not digest.isascii() or any(char not in "0123456789abcdefABCDEF" for char in digest):
            raise ValueError("password hash digest must be hexadecimal")
        if method == "pbkdf2":
            if len(method_parts) != 3 or method_parts[1] not in {"sha256", "sha512"}:
                raise ValueError("unsupported PBKDF2 configuration")
            iterations = int(method_parts[2])
            # Werkzeug 3.1 raised its default to one million iterations.
            if not 1_000_000 <= iterations <= 10_000_000:
                raise ValueError("PBKDF2 work factor is outside the supported range")
            expected_digest_length = hashlib.new(method_parts[1]).digest_size * 2
        elif method == "scrypt":
            if len(method_parts) != 4:
                raise ValueError("scrypt parameters are required")
            cost, block_size, parallelism = map(int, method_parts[1:])
            if not (32_768 <= cost <= 262_144 and
                    8 <= block_size <= 16 and 1 <= parallelism <= 4):
                raise ValueError("scrypt work factor is outside the supported range")
            expected_digest_length = 128
        else:
            raise ValueError("unsupported password hash method")
        if len(digest) != expected_digest_length:
            raise ValueError("password hash digest has an invalid length")
        # Werkzeug returns False for a password mismatch and raises for an
        # unsupported method or invalid method parameters.
        check_password_hash(password_hash, "securewatch-configuration-check")
    except Exception:
        raise RuntimeError(
            "SECUREWATCH_DEMO_PASSWORD_HASH must be a valid, supported Werkzeug "
            "hash with at least 1,000,000 PBKDF2 iterations or scrypt N >= 32768."
        ) from None

if AUTH_ENABLED and not DEMO_USERNAME:
    raise RuntimeError(
        "SECUREWATCH_DEMO_USERNAME is required when authentication is enabled."
    )

if AUTH_ENABLED and not DEMO_PASSWORD_HASH:
    raise RuntimeError(
        "SECUREWATCH_DEMO_PASSWORD_HASH is required when authentication is enabled."
    )

if IS_PRODUCTION and AUTH_ENABLED:
    _validate_password_hash(DEMO_PASSWORD_HASH)


# Session security
PERMANENT_SESSION_LIFETIME = timedelta(minutes=30)
SESSION_COOKIE_HTTPONLY = True
SESSION_COOKIE_SAMESITE = "Lax"
SESSION_COOKIE_SECURE = _environment_bool("SECUREWATCH_HTTPS_ONLY", "False")

_trusted_proxy_hops = os.environ.get("SECUREWATCH_TRUSTED_PROXY_HOPS")
if _trusted_proxy_hops is None:
    TRUSTED_PROXY_HOPS = 0
else:
    try:
        TRUSTED_PROXY_HOPS = int(_trusted_proxy_hops)
    except ValueError as error:
        raise RuntimeError(
            "SECUREWATCH_TRUSTED_PROXY_HOPS must be a non-negative integer."
        ) from error
    if TRUSTED_PROXY_HOPS < 0:
        raise RuntimeError(
            "SECUREWATCH_TRUSTED_PROXY_HOPS must be a non-negative integer."
        )


# File upload settings
_max_content_length = os.environ.get(
    "SECUREWATCH_MAX_CONTENT_LENGTH", str(5 * 1024 * 1024)
)
try:
    MAX_CONTENT_LENGTH = int(_max_content_length)
except ValueError as error:
    raise RuntimeError(
        "SECUREWATCH_MAX_CONTENT_LENGTH must be a positive integer in bytes."
    ) from error

if MAX_CONTENT_LENGTH <= 0:
    raise RuntimeError(
        "SECUREWATCH_MAX_CONTENT_LENGTH must be a positive integer in bytes."
    )

ALLOWED_EXTENSIONS = {"jsonl"}


if IS_PRODUCTION:
    if len(SECRET_KEY) < 32:
        raise RuntimeError(
            "SECUREWATCH_SECRET_KEY must contain at least 32 characters in production."
        )
    if DEBUG:
        raise RuntimeError("SECUREWATCH_DEBUG must be disabled in production.")
    if not AUTH_ENABLED:
        raise RuntimeError(
            "SECUREWATCH_AUTH_ENABLED must be enabled in production."
        )
    if not SESSION_COOKIE_SECURE:
        raise RuntimeError(
            "SECUREWATCH_HTTPS_ONLY must be enabled in production."
        )
    if TRUSTED_PROXY_HOPS < 1:
        raise RuntimeError(
            "SECUREWATCH_TRUSTED_PROXY_HOPS must be configured to the verified "
            "number of trusted client-IP proxies in production."
        )
    if not DATABASE_URL_CONFIGURED or DATABASE_BACKEND != "postgresql":
        raise RuntimeError(
            "DATABASE_URL must configure PostgreSQL in production."
        )
    try:
        production_database_url = make_url(DATABASE_URL)
    except Exception as error:
        raise RuntimeError(
            "DATABASE_URL must be a valid PostgreSQL connection URL in production."
        ) from None
    if production_database_url.drivername not in {
        "postgres", "postgresql", "postgresql+psycopg"
    }:
        raise RuntimeError(
            "DATABASE_URL must use PostgreSQL with Psycopg in production."
        )
    if DATABASE_SSLMODE.lower() not in {"require", "verify-ca", "verify-full"}:
        raise RuntimeError(
            "SECUREWATCH_DATABASE_SSLMODE must require TLS in production."
        )
