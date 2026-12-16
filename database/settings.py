"""Database-only settings shared by the app and Alembic.

This module deliberately does not import Flask configuration or require an
application secret, so schema-management commands can run independently.
"""

import os


BASE_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), os.pardir))
DATABASE_DIR = os.path.join(BASE_DIR, "database")

_sqlite_path_setting = os.environ.get("SECUREWATCH_SQLITE_PATH")
if _sqlite_path_setting is None:
    DATABASE_PATH = os.path.join(DATABASE_DIR, "securewatch.db")
elif not _sqlite_path_setting.strip():
    DATABASE_PATH = _sqlite_path_setting
else:
    DATABASE_PATH = os.path.expanduser(_sqlite_path_setting.strip())
    if not os.path.isabs(DATABASE_PATH):
        DATABASE_PATH = os.path.join(BASE_DIR, DATABASE_PATH)
    DATABASE_PATH = os.path.abspath(DATABASE_PATH)

_database_url_setting = os.environ.get("DATABASE_URL")
DATABASE_URL_CONFIGURED = _database_url_setting is not None

if DATABASE_URL_CONFIGURED and not _database_url_setting.strip():
    raise RuntimeError(
        "DATABASE_URL is set but empty; unset it to use SQLite or provide a PostgreSQL URL."
    )

DATABASE_URL = (
    _database_url_setting.strip()
    if DATABASE_URL_CONFIGURED
    else ""
)
DATABASE_BACKEND = (
    "postgresql" if DATABASE_URL_CONFIGURED else "sqlite"
)

if DATABASE_BACKEND == "sqlite" and not DATABASE_PATH.strip():
    raise RuntimeError(
        "SECUREWATCH_SQLITE_PATH must name a database file when SQLite is selected."
    )

DATABASE_SSLMODE = os.environ.get("SECUREWATCH_DATABASE_SSLMODE", "require").strip()
_connect_timeout = os.environ.get(
    "SECUREWATCH_DATABASE_CONNECT_TIMEOUT", "10"
).strip()
_prepare_threshold = os.environ.get(
    "SECUREWATCH_DATABASE_PREPARE_THRESHOLD", "none"
).strip()

if DATABASE_BACKEND == "postgresql":
    valid_ssl_modes = {
        "disable", "allow", "prefer", "require", "verify-ca", "verify-full"
    }
    if DATABASE_SSLMODE and DATABASE_SSLMODE.lower() not in valid_ssl_modes:
        raise RuntimeError(
            "SECUREWATCH_DATABASE_SSLMODE must be one of "
            "disable, allow, prefer, require, verify-ca, verify-full, or empty."
        )

    try:
        DATABASE_CONNECT_TIMEOUT = int(_connect_timeout)
    except ValueError as error:
        raise RuntimeError(
            "SECUREWATCH_DATABASE_CONNECT_TIMEOUT must be a positive integer."
        ) from error

    if DATABASE_CONNECT_TIMEOUT <= 0:
        raise RuntimeError(
            "SECUREWATCH_DATABASE_CONNECT_TIMEOUT must be a positive integer."
        )

    if _prepare_threshold.lower() in ("", "none", "null"):
        DATABASE_PREPARE_THRESHOLD = None
    else:
        try:
            DATABASE_PREPARE_THRESHOLD = int(_prepare_threshold)
        except ValueError as error:
            raise RuntimeError(
                "SECUREWATCH_DATABASE_PREPARE_THRESHOLD must be a non-negative integer or 'none'."
            ) from error

        if DATABASE_PREPARE_THRESHOLD < 0:
            raise RuntimeError(
                "SECUREWATCH_DATABASE_PREPARE_THRESHOLD must be a non-negative integer or 'none'."
            )
else:
    DATABASE_CONNECT_TIMEOUT = 10
    DATABASE_PREPARE_THRESHOLD = None
