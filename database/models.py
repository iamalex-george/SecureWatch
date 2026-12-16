from sqlalchemy import (
    CheckConstraint,
    Column,
    ForeignKey,
    Index,
    Integer,
    MetaData,
    String,
    Table,
    text,
    Text,
    UniqueConstraint,
)
from sqlalchemy.ext.compiler import compiles
from sqlalchemy.sql.expression import ColumnElement

from database.db import get_engine


metadata = MetaData(
    naming_convention={
        "ix": "ix_%(table_name)s_%(column_0_name)s",
        "uq": "uq_%(table_name)s_%(column_0_name)s",
        "ck": "%(constraint_name)s",
        "fk": "fk_%(table_name)s_%(column_0_name)s_%(referred_table_name)s",
        "pk": "pk_%(table_name)s",
    }
)


class _UtcTimestampDefault(ColumnElement):
    """Dialect-compiled UTC ISO timestamp expression for server defaults."""

    inherit_cache = True
    type = Text()


@compiles(_UtcTimestampDefault, "sqlite")
def _compile_sqlite_utc_timestamp_default(_element, _compiler, **_kw):
    # SQLite's %f clock is millisecond precision; pad to the canonical six
    # fractional digits while retaining SQLite's UTC clock and trailing Z.
    return "strftime('%Y-%m-%dT%H:%M:%f000Z', 'now')"


@compiles(_UtcTimestampDefault, "postgresql")
def _compile_postgresql_utc_timestamp_default(_element, _compiler, **_kw):
    return (
        "to_char(CURRENT_TIMESTAMP AT TIME ZONE 'UTC', "
        "'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"')"
    )


security_events = Table(
    "security_events",
    metadata,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column("source", Text, nullable=False),
    Column("event_timestamp", Text, nullable=False),
    Column("hostname", Text),
    Column("username", Text),
    Column("event_type", Text),
    Column("severity", Text),
    Column("description", Text),
    Column("raw_event", Text),
    Column("created_at", Text, server_default=_UtcTimestampDefault()),
    sqlite_autoincrement=True,
)


alerts = Table(
    "alerts",
    metadata,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column("event_id", Integer, ForeignKey("security_events.id")),
    Column("rule_name", Text, nullable=False),
    Column("title", Text, nullable=False),
    Column("description", Text),
    Column("severity", Text, nullable=False),
    Column("status", Text, server_default="Open"),
    Column("created_at", Text, server_default=_UtcTimestampDefault()),
    Index(
        "uq_alerts_event_id_rule_name",
        "event_id",
        "rule_name",
        unique=True,
    ),
    sqlite_autoincrement=True,
)


incidents = Table(
    "incidents",
    metadata,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column("title", Text, nullable=False),
    Column("severity", Text, nullable=False),
    Column("status", Text, server_default="Open"),
    Column("summary", Text),
    Column("opened_at", Text, server_default=_UtcTimestampDefault()),
    Column("closed_at", Text),
    sqlite_autoincrement=True,
)


incident_alerts = Table(
    "incident_alerts",
    metadata,
    Column(
        "incident_id",
        Integer,
        ForeignKey("incidents.id"),
        primary_key=True,
        nullable=False,
    ),
    Column(
        "alert_id",
        Integer,
        ForeignKey("alerts.id"),
        primary_key=True,
        nullable=False,
    ),
    Column("linked_at", Text, server_default=_UtcTimestampDefault()),
)


incident_notes = Table(
    "incident_notes",
    metadata,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column(
        "incident_id",
        Integer,
        ForeignKey("incidents.id"),
        nullable=False,
    ),
    Column("note_type", Text),
    Column("note", Text, nullable=False),
    Column("created_at", Text, server_default=_UtcTimestampDefault()),
    sqlite_autoincrement=True,
)


alert_evidence = Table(
    "alert_evidence",
    metadata,
    Column(
        "alert_id",
        Integer,
        ForeignKey("alerts.id"),
        primary_key=True,
        nullable=False,
    ),
    Column(
        "event_id",
        Integer,
        ForeignKey("security_events.id"),
        primary_key=True,
        nullable=False,
    ),
    Column(
        "evidence_role",
        Text,
        nullable=False,
        server_default="supporting",
    ),
    Column("linked_at", Text, server_default=_UtcTimestampDefault()),
)


log_imports = Table(
    "log_imports",
    metadata,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column("filename", Text, nullable=False),
    Column("file_hash", Text, nullable=False, unique=True),
    Column("source", Text, nullable=False),
    Column("processed_events", Integer, nullable=False, server_default="0"),
    Column("failed_events", Integer, nullable=False, server_default="0"),
    Column("saved_events", Integer, nullable=False, server_default="0"),
    Column("status", Text, nullable=False),
    Column("imported_at", Text, server_default=_UtcTimestampDefault()),
    sqlite_autoincrement=True,
)


incident_investigations = Table(
    "incident_investigations",
    metadata,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column(
        "incident_id",
        Integer,
        ForeignKey("incidents.id"),
        nullable=False,
        unique=True,
    ),
    Column("analyst_name", Text),
    Column("investigation_summary", Text),
    Column("suspicious_indicators", Text),
    Column("potential_impact", Text),
    Column("recommended_actions", Text),
    Column("additional_observations", Text),
    Column(
        "review_status",
        Text,
        nullable=False,
        server_default="Draft",
    ),
    Column("submitted_at", Text),
    Column("reviewer_name", Text),
    Column("review_notes", Text),
    Column("reviewed_at", Text),
    Column("created_at", Text, server_default=_UtcTimestampDefault()),
    Column("updated_at", Text, server_default=_UtcTimestampDefault()),
    CheckConstraint(
        "review_status IN "
        "('Draft', 'Submitted for Review', 'Reviewed')",
        name="ck_incident_investigations_review_status",
    ),
    sqlite_autoincrement=True,
)


login_rate_limits = Table(
    "login_rate_limits",
    metadata,
    Column("client_key", String(64), primary_key=True),
    Column("window_started_at", Text, nullable=False),
    Column("failed_attempts", Integer, nullable=False),
    Column("cooldown_until", Text),
)


login_rate_limit_reservations = Table(
    "login_rate_limit_reservations",
    metadata,
    Column("reservation_id", String(32), primary_key=True),
    Column(
        "client_key",
        String(64),
        ForeignKey("login_rate_limits.client_key", ondelete="CASCADE"),
        nullable=False,
    ),
    Column("window_started_at", Text, nullable=False),
    Column("expires_at", Text, nullable=False),
    Index("ix_login_rate_limit_reservations_client_key", "client_key"),
)


def create_tables():
    """Create all SecureWatch database tables."""

    engine = get_engine()

    try:
        metadata.create_all(engine)
        print("SecureWatch database tables created successfully.")
    except Exception as error:
        print("Database table creation failed:", error)
        raise


if __name__ == "__main__":
    create_tables()
