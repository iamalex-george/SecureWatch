"""Use canonical UTC text for database-generated workflow timestamps.

Revision ID: 0003_utc_timestamp_defaults
Revises: 0002_alert_identity
Create Date: 2026-12-14
"""

from typing import Sequence, Union
import re

from alembic import op
import sqlalchemy as sa


revision: str = "0003_utc_timestamp_defaults"
down_revision: Union[str, None] = "0002_alert_identity"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, None] = None


TIMESTAMP_COLUMNS = {
    "security_events": ("created_at",),
    "alerts": ("created_at",),
    "incidents": ("opened_at",),
    "incident_alerts": ("linked_at",),
    "incident_notes": ("created_at",),
    "alert_evidence": ("linked_at",),
    "log_imports": ("imported_at",),
    "incident_investigations": ("created_at", "updated_at"),
}

SQLITE_UTC_DEFAULT = "(strftime('%Y-%m-%dT%H:%M:%f000Z', 'now'))"
POSTGRESQL_UTC_DEFAULT = (
    "to_char(CURRENT_TIMESTAMP AT TIME ZONE 'UTC', "
    "'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"')"
)
LEGACY_DEFAULT = "CURRENT_TIMESTAMP"

_COLUMN_START = re.compile(
    r'\s*(?:"(?P<double>[^"]+)"|`(?P<backtick>[^`]+)`|'
    r'\[(?P<bracket>[^]]+)\]|(?P<plain>[A-Za-z_][A-Za-z0-9_]*))'
)
_LEGACY_COLUMN = re.compile(
    r'^\s*(?:"(?P<double>[^"]+)"|`(?P<backtick>[^`]+)`|'
    r'\[(?P<bracket>[^]]+)\]|(?P<plain>[A-Za-z_][A-Za-z0-9_]*))'
    r'\s+TEXT\s+DEFAULT\s+CURRENT_TIMESTAMP\s*$',
    re.IGNORECASE,
)
_NEW_COLUMN_TEMPLATE = (
    r'^\s*(?:"{name}"|`{name}`|\[{name}\]|{name})'
    r'\s+TEXT\s+DEFAULT\s+\(strftime\('
    r"'%Y-%m-%dT%H:%M:%f000Z',\s*'now'\)\)\s*$"
)


def _column_name(definition):
    match = _COLUMN_START.match(definition)
    if match is None:
        return None
    return next(value for value in match.groupdict().values() if value is not None)


def _definition_ranges(create_sql):
    """Return top-level CREATE TABLE clauses, respecting SQL quoting."""
    opening = create_sql.find("(")
    if opening < 0:
        raise RuntimeError("Table definition has no opening parenthesis.")

    ranges = []
    start = opening + 1
    depth = 0
    quote = None
    index = start
    while index < len(create_sql):
        char = create_sql[index]
        if quote is not None:
            if char == quote:
                if index + 1 < len(create_sql) and create_sql[index + 1] == quote:
                    index += 1
                else:
                    quote = None
        elif char in ("'", '"', "`", "["):
            quote = "]" if char == "[" else char
        elif char == "(":
            depth += 1
        elif char == ")":
            if depth == 0:
                ranges.append((start, index))
                return ranges
            depth -= 1
        elif char == "," and depth == 0:
            ranges.append((start, index))
            start = index + 1
        index += 1

    raise RuntimeError("Table definition has unbalanced SQL quoting or parentheses.")


def _replace_column_default(create_sql, table_name, column_name, direction):
    clauses = _definition_ranges(create_sql)
    matching = [
        (start, end, create_sql[start:end])
        for start, end in clauses
        if _column_name(create_sql[start:end]) == column_name
    ]
    if len(matching) != 1:
        raise RuntimeError(
            f"Expected exactly one definition for {table_name}.{column_name}; "
            f"found {len(matching)}."
        )

    start, end, definition = matching[0]
    if direction == "upgrade":
        match = _LEGACY_COLUMN.fullmatch(definition)
        if match is None or next(
            value for value in match.groupdict().values() if value is not None
        ).lower() != column_name.lower():
            raise RuntimeError(
                f"Unexpected original definition for {table_name}.{column_name}."
            )
        updated = re.sub(
            r"\bDEFAULT\s+CURRENT_TIMESTAMP\b",
            f"DEFAULT {SQLITE_UTC_DEFAULT}",
            definition,
            count=1,
            flags=re.IGNORECASE,
        )
    elif direction == "downgrade":
        expected_new = re.compile(
            _NEW_COLUMN_TEMPLATE.format(name=re.escape(column_name)),
            re.IGNORECASE,
        )
        if expected_new.fullmatch(definition) is None:
            raise RuntimeError(
                f"Unexpected current definition for {table_name}.{column_name}."
            )
        updated = re.sub(
            r"\bDEFAULT\s+\(\s*strftime\('%Y-%m-%dT%H:%M:%f000Z',\s*'now'\)\s*\)",
            f"DEFAULT {LEGACY_DEFAULT}",
            definition,
            count=1,
            flags=re.IGNORECASE,
        )
    else:
        raise ValueError(f"Unknown migration direction: {direction}")

    if updated == definition:
        raise RuntimeError(f"No default change made for {table_name}.{column_name}.")
    return create_sql[:start] + updated + create_sql[end:]


def _read_table_sql(connection, table_name):
    rows = connection.execute(
        sa.text(
            "SELECT sql FROM sqlite_schema "
            "WHERE type='table' AND name=:table_name"
        ),
        {"table_name": table_name},
    ).scalars().all()
    if len(rows) != 1 or not rows[0]:
        raise RuntimeError(
            f"Expected exactly one SQLite table definition for {table_name}; "
            f"found {len(rows)}."
        )
    return rows[0]


def _validate_sqlite_definitions(connection, direction):
    found = 0
    for table_name, column_names in TIMESTAMP_COLUMNS.items():
        create_sql = _read_table_sql(connection, table_name)
        for column_name in column_names:
            updated = _replace_column_default(
                create_sql, table_name, column_name, direction
            )
            if updated == create_sql:
                raise RuntimeError(
                    f"Definition validation did not identify {table_name}.{column_name}."
                )
            found += 1
    if found != 9:
        raise RuntimeError(f"Expected nine timestamp defaults; found {found}.")


def _set_sqlite_defaults(direction):
    connection = op.get_bind()
    # Obtain the SQLite write reservation before inspecting schema, so another
    # writer cannot change a table definition between validation and update.
    connection.exec_driver_sql("BEGIN IMMEDIATE")
    if connection.exec_driver_sql("PRAGMA foreign_keys").scalar_one() != 1:
        raise RuntimeError("SQLite foreign-key enforcement must remain enabled.")

    # Validate all nine clauses before enabling direct schema writes.
    _validate_sqlite_definitions(connection, direction)
    old_schema_version = connection.exec_driver_sql(
        "PRAGMA schema_version"
    ).scalar_one()
    writable_schema_enabled = False
    successful_changes = 0
    try:
        connection.exec_driver_sql("PRAGMA writable_schema=ON")
        writable_schema_enabled = True
        for table_name, column_names in TIMESTAMP_COLUMNS.items():
            for column_name in column_names:
                old_sql = _read_table_sql(connection, table_name)
                new_sql = _replace_column_default(
                    old_sql, table_name, column_name, direction
                )
                result = connection.execute(
                    sa.text(
                        "UPDATE sqlite_schema SET sql=:sql "
                        "WHERE type='table' AND name=:table_name AND sql=:old_sql"
                    ),
                    {"sql": new_sql, "table_name": table_name, "old_sql": old_sql},
                )
                if result.rowcount != 1:
                    raise RuntimeError(
                        f"Expected one schema update for {table_name}.{column_name}; "
                        f"updated {result.rowcount}."
                    )
                successful_changes += 1

        if successful_changes != 9:
            raise RuntimeError(
                f"Expected nine schema updates; made {successful_changes}."
            )

        connection.exec_driver_sql(
            f"PRAGMA schema_version={old_schema_version + 1}"
        )
        if connection.exec_driver_sql("PRAGMA schema_version").scalar_one() != (
            old_schema_version + 1
        ):
            raise RuntimeError("SQLite schema_version did not advance exactly once.")
    finally:
        if writable_schema_enabled:
            connection.exec_driver_sql("PRAGMA writable_schema=OFF")

    # Force this connection to parse every changed CREATE TABLE statement and
    # validate the resulting schema while still inside Alembic's transaction.
    resulting_direction = "downgrade" if direction == "upgrade" else "upgrade"
    _validate_sqlite_definitions(connection, resulting_direction)
    for table_name in TIMESTAMP_COLUMNS:
        connection.exec_driver_sql(
            f'SELECT * FROM "{table_name}" LIMIT 0'
        ).fetchall()

    integrity = connection.exec_driver_sql("PRAGMA integrity_check").scalar_one()
    if integrity != "ok":
        raise RuntimeError(f"SQLite integrity_check failed: {integrity}")
    foreign_key_issues = connection.exec_driver_sql(
        "PRAGMA foreign_key_check"
    ).all()
    if foreign_key_issues:
        raise RuntimeError(
            "SQLite foreign_key_check failed after timestamp-default update: "
            f"{[tuple(row) for row in foreign_key_issues]}"
        )


def _set_postgresql_defaults(default_sql):
    for table_name, column_names in TIMESTAMP_COLUMNS.items():
        for column_name in column_names:
            op.alter_column(
                table_name,
                column_name,
                existing_type=sa.Text(),
                existing_nullable=True,
                server_default=sa.text(default_sql),
            )


def upgrade() -> None:
    dialect_name = op.get_bind().dialect.name
    if dialect_name == "sqlite":
        _set_sqlite_defaults("upgrade")
    elif dialect_name == "postgresql":
        _set_postgresql_defaults(POSTGRESQL_UTC_DEFAULT)
    else:
        raise RuntimeError(
            "Timestamp-default migration supports SQLite and PostgreSQL; "
            f"got {dialect_name}."
        )


def downgrade() -> None:
    dialect_name = op.get_bind().dialect.name
    if dialect_name == "sqlite":
        _set_sqlite_defaults("downgrade")
    elif dialect_name == "postgresql":
        _set_postgresql_defaults(LEGACY_DEFAULT)
    else:
        raise RuntimeError(
            "Timestamp-default migration supports SQLite and PostgreSQL; "
            f"got {dialect_name}."
        )
