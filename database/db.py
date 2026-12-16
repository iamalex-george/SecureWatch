import os
import sys
from threading import RLock

from sqlalchemy import create_engine, event, text
from sqlalchemy.engine import URL, make_url
from sqlalchemy.exc import ArgumentError
from sqlalchemy.pool import NullPool

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, BASE_DIR)

from database.settings import (
    DATABASE_CONNECT_TIMEOUT,
    DATABASE_PATH,
    DATABASE_PREPARE_THRESHOLD,
    DATABASE_SSLMODE,
    DATABASE_URL,
)


_engine = None
_engine_lock = RLock()


def _postgresql_url(raw_url):
    """Validate and normalize a configured PostgreSQL URL."""
    if not raw_url:
        raise ValueError("DATABASE_URL is set but empty.")

    try:
        parsed_url = make_url(raw_url)
    except (ArgumentError, ValueError) as error:
        raise ValueError("DATABASE_URL is not a valid SQLAlchemy URL.") from error

    if parsed_url.drivername in ("postgres", "postgresql"):
        parsed_url = parsed_url.set(drivername="postgresql+psycopg")
    elif parsed_url.drivername != "postgresql+psycopg":
        raise ValueError(
            "DATABASE_URL must use PostgreSQL with the Psycopg 3 driver; "
            f"received scheme '{parsed_url.drivername}'."
        )

    return parsed_url


def get_engine():
    """Return the cached SQLAlchemy engine for the configured backend."""
    global _engine

    with _engine_lock:
        if _engine is not None:
            return _engine

        if DATABASE_URL:
            database_url = _postgresql_url(DATABASE_URL.strip())
            sslmode = DATABASE_SSLMODE.strip().lower()

            connect_args = {
                "prepare_threshold": DATABASE_PREPARE_THRESHOLD,
                "connect_timeout": DATABASE_CONNECT_TIMEOUT,
            }
            if sslmode:
                connect_args["sslmode"] = sslmode

            _engine = create_engine(
                database_url,
                poolclass=NullPool,
                pool_pre_ping=True,
                connect_args=connect_args,
            )
        else:
            database_parent = os.path.dirname(DATABASE_PATH)
            if database_parent:
                os.makedirs(database_parent, exist_ok=True)
            sqlite_url = URL.create("sqlite", database=DATABASE_PATH)
            _engine = create_engine(
                sqlite_url,
                connect_args={"check_same_thread": False},
            )

            @event.listens_for(_engine, "connect")
            def enable_sqlite_foreign_keys(dbapi_connection, _connection_record):
                cursor = dbapi_connection.cursor()
                try:
                    cursor.execute("PRAGMA foreign_keys=ON")
                finally:
                    cursor.close()

        return _engine


def get_connection():
    """Return a SQLAlchemy Connection; callers must close it when finished."""
    # Serialize connect against dispose_engine so no caller receives a
    # connection from an engine while it is being replaced or disposed.
    with _engine_lock:
        return get_engine().connect()


def dispose_engine():
    """Dispose the cached engine after callers close all active connections.

    This does not forcibly close checked-out connections. The application must
    stop database work and close every connection before calling this function.
    """
    global _engine

    with _engine_lock:
        engine = _engine
        _engine = None
        if engine is not None:
            engine.dispose()


def initialize_database():
    """Verify connectivity without creating or changing database contents."""
    with get_connection() as connection:
        connection.execute(text("SELECT 1"))
        dialect_name = connection.dialect.name

    print(
        f"SecureWatch database connection successful ({dialect_name})."
    )


if __name__ == "__main__":
    initialize_database()
