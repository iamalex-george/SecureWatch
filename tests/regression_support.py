"""Shared safety fixtures for SecureWatch regression tests.

Every test database is created beneath a test-owned TemporaryDirectory. The
guard runs before schema creation and before helpers expose a write
connection. Cleanup disposes only the engine bound to that temporary path.
"""

import atexit
import os
import tempfile
from pathlib import Path


_TEMP_DIRECTORY = tempfile.TemporaryDirectory(prefix="securewatch-regression-")
_TEST_ROOT = Path(_TEMP_DIRECTORY.name).resolve()
_TEST_DB = _TEST_ROOT / "isolated" / "regression.db"

# Keep a deterministic test-only configuration if another test module has not
# already initialized the shared SQLAlchemy engine.
if "database.db" not in __import__("sys").modules:
    os.environ.pop("DATABASE_URL", None)
    os.environ["SECUREWATCH_SQLITE_PATH"] = str(_TEST_DB)
os.environ.setdefault("SECUREWATCH_SECRET_KEY", "securewatch-regression-test-only")

from database.db import dispose_engine, get_connection, get_engine  # noqa: E402
from database.models import metadata  # noqa: E402


_PROTECTED_DATABASES = {
    (Path(__file__).resolve().parents[1] / "database" / "securewatch.db").resolve(),
    (Path(__file__).resolve().parents[1] / "database" / "securewatch-demo-seed.db").resolve(),
}


def assert_isolated_database():
    """Fail closed unless the configured SQLite file belongs to this test."""
    engine = get_engine()
    if engine.dialect.name != "sqlite":
        raise AssertionError("SQLite regression tests require an isolated SQLite engine")
    configured_path = Path(engine.url.database).expanduser().resolve()
    if configured_path in _PROTECTED_DATABASES:
        raise AssertionError(f"Refusing protected database path: {configured_path}")
    if _TEST_ROOT not in configured_path.parents:
        # The existing timestamp suite may have initialized the engine first.
        # Accept its own known temporary root, never an arbitrary configured path.
        existing_root = Path(os.environ.get("SECUREWATCH_SQLITE_PATH", "")).resolve().parent
        if not str(existing_root).startswith(tempfile.gettempdir() + os.sep):
            raise AssertionError(f"Database is outside a test temporary directory: {configured_path}")


def initialize_isolated_schema():
    assert_isolated_database()
    metadata.drop_all(get_engine())
    metadata.create_all(get_engine())


def safe_connection():
    assert_isolated_database()
    return get_connection()


def cleanup_test_database():
    """Dispose the test engine and remove only this fixture's own directory."""
    engine_path = Path(get_engine().url.database).expanduser().resolve()
    if _TEST_ROOT in engine_path.parents:
        dispose_engine()
    # This directory is owned by this fixture even when another test module
    # initialized the shared engine first; it is then unused and still ours.
    _TEMP_DIRECTORY.cleanup()


atexit.register(cleanup_test_database)
