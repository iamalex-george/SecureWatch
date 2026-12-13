import os
from datetime import timedelta


# Main project directory
BASE_DIR = os.path.abspath(os.path.dirname(__file__))


# Database configuration (local development)
DATABASE_DIR = os.path.join(BASE_DIR, "database")
DATABASE_PATH = os.path.join(DATABASE_DIR, "securewatch.db")


# Log data directory
DATA_DIR = os.path.join(BASE_DIR, "data")
SAMPLE_LOG_DIR = os.path.join(DATA_DIR, "sample_logs")


# Report storage directory
REPORT_DIR = os.path.join(BASE_DIR, "reports")


# Flask application settings
SECRET_KEY = os.environ.get("SECUREWATCH_SECRET_KEY")

if not SECRET_KEY:
    raise RuntimeError(
        "SECUREWATCH_SECRET_KEY environment variable is required."
    )

DEBUG = os.environ.get("SECUREWATCH_DEBUG", "False").lower() in (
    "true", "1", "yes"
)


# Single demo account authentication
AUTH_ENABLED = os.environ.get(
    "SECUREWATCH_AUTH_ENABLED", "False"
).lower() in ("true", "1", "yes")

DEMO_USERNAME = os.environ.get("SECUREWATCH_DEMO_USERNAME", "")
DEMO_PASSWORD_HASH = os.environ.get("SECUREWATCH_DEMO_PASSWORD_HASH", "")

if AUTH_ENABLED and not DEMO_USERNAME:
    raise RuntimeError(
        "SECUREWATCH_DEMO_USERNAME is required when authentication is enabled."
    )

if AUTH_ENABLED and not DEMO_PASSWORD_HASH:
    raise RuntimeError(
        "SECUREWATCH_DEMO_PASSWORD_HASH is required when authentication is enabled."
    )


# Session security
PERMANENT_SESSION_LIFETIME = timedelta(minutes=30)
SESSION_COOKIE_HTTPONLY = True
SESSION_COOKIE_SAMESITE = "Lax"
SESSION_COOKIE_SECURE = os.environ.get(
    "SECUREWATCH_HTTPS_ONLY", "False"
).lower() in ("true", "1", "yes")


# File upload settings
MAX_CONTENT_LENGTH = 5 * 1024 * 1024  # 5 MB
ALLOWED_EXTENSIONS = {"jsonl"}

# Database backend selection
# DATABASE_URL is supplied by the hosting environment for PostgreSQL.
DATABASE_URL = os.environ.get("DATABASE_URL", "").strip()

DATABASE_BACKEND = (
    "postgresql" if DATABASE_URL else "sqlite"
)
