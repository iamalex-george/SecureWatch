#!/usr/bin/env python3
"""Read-only database schema and duplicate-alert preflight reports."""

import argparse
import json
from pathlib import Path
import sys


PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

from alembic.autogenerate import compare_metadata
from alembic.migration import MigrationContext
from sqlalchemy import MetaData, create_engine, func, inspect, select, text
from sqlalchemy.schema import (
    CheckConstraint,
    ForeignKeyConstraint,
    PrimaryKeyConstraint,
    UniqueConstraint,
    DefaultClause,
)
from sqlalchemy.engine import URL

from database.db import get_engine
from database.models import (
    alert_evidence,
    alerts,
    incident_alerts,
    incidents,
    metadata,
)
from database.settings import BASE_DIR, DATABASE_BACKEND, DATABASE_PATH


def _protected_paths():
    database_dir = Path(BASE_DIR) / "database"
    return {
        (database_dir / "securewatch.db").resolve(),
        (database_dir / "securewatch-demo-seed.db").resolve(),
    }


def _read_only_connection():
    """Open a read-only SQLite file or PostgreSQL transaction."""
    if DATABASE_BACKEND == "sqlite":
        path = Path(DATABASE_PATH).resolve()
        if path in _protected_paths():
            raise RuntimeError(
                "Preflight refuses to open securewatch.db or "
                "securewatch-demo-seed.db. Use a disposable copy."
            )
        if not path.is_file():
            raise FileNotFoundError(
                f"SQLite preflight requires an existing database file: {path}"
            )

        readonly_url = URL.create(
            "sqlite",
            database=f"file:{path}",
            query={"mode": "ro", "uri": "true"},
        )
        engine = create_engine(readonly_url, connect_args={"uri": True})
        connection = engine.connect()
        return engine, connection

    engine = get_engine()
    connection = engine.connect()
    connection.exec_driver_sql("SET TRANSACTION READ ONLY")
    return engine, connection


def _metadata_for_revision(revision):
    """Return metadata matching head or the frozen 0001 baseline."""
    target_metadata = MetaData(naming_convention=metadata.naming_convention)
    for table in metadata.sorted_tables:
        table.to_metadata(target_metadata)

    if revision == "0001_baseline":
        target_metadata.remove(
            target_metadata.tables["login_rate_limit_reservations"]
        )
        target_metadata.remove(target_metadata.tables["login_rate_limits"])
        legacy_defaults = {
            "security_events": ("created_at",),
            "alerts": ("created_at",),
            "incidents": ("opened_at",),
            "incident_alerts": ("linked_at",),
            "incident_notes": ("created_at",),
            "alert_evidence": ("linked_at",),
            "log_imports": ("imported_at",),
            "incident_investigations": ("created_at", "updated_at"),
        }
        for table_name, column_names in legacy_defaults.items():
            for column_name in column_names:
                target_metadata.tables[table_name].c[column_name].server_default = (
                    DefaultClause(text("CURRENT_TIMESTAMP"))
                )

        alerts_table = target_metadata.tables["alerts"]
        for index in tuple(alerts_table.indexes):
            if index.name == "uq_alerts_event_id_rule_name":
                alerts_table.indexes.remove(index)

    return target_metadata


def _schema_preflight(connection, revision="head"):
    target_metadata = _metadata_for_revision(revision)
    if connection.dialect.name == "sqlite":
        differences = _sqlite_schema_differences(connection, target_metadata)
    else:
        def include_object(obj, name, obj_type, reflected, compare_to):
            if obj_type == "table" and name == "alembic_version":
                return False
            return True

        migration_context = MigrationContext.configure(
            connection,
            opts={
                "compare_type": True,
                "compare_server_default": True,
                "include_object": include_object,
            },
        )
        differences = compare_metadata(migration_context, target_metadata)

    report = {
        "backend": connection.dialect.name,
        "schema_target": revision,
        "tables": inspect(connection).get_table_names(),
        "schema_matches_metadata": not differences,
        "differences": [repr(item) for item in differences],
    }

    if connection.dialect.name == "sqlite":
        integrity = connection.exec_driver_sql("PRAGMA integrity_check").scalar_one()
        foreign_key_issues = connection.exec_driver_sql(
            "PRAGMA foreign_key_check"
        ).all()
        report["integrity_check"] = integrity
        report["foreign_key_issues"] = [tuple(row) for row in foreign_key_issues]

        autoincrement_tables = {
            table.name
            for table in target_metadata.tables.values()
            if table.dialect_options["sqlite"].get("autoincrement")
        }
        table_sql = dict(connection.execute(text(
            "SELECT name, sql FROM sqlite_master WHERE type='table'"
        )).all())
        missing_autoincrement = sorted(
            table_name
            for table_name in autoincrement_tables
            if table_name not in table_sql
            or "AUTOINCREMENT" not in (table_sql[table_name] or "").upper()
        )
        report["missing_autoincrement_tables"] = missing_autoincrement

    return report


def _normalize_sql(value):
    if value is None:
        return None
    normalized = " ".join(str(value).strip().split())
    while normalized.startswith("(") and normalized.endswith(")"):
        normalized = normalized[1:-1].strip()
    if len(normalized) >= 2 and normalized[0] == normalized[-1] == "'":
        normalized = normalized[1:-1]
    return normalized.lower()


def _sqlite_schema_differences(connection, target_metadata=None):
    """Compare SQLite schema semantics while ignoring legacy constraint names."""
    target_metadata = target_metadata or metadata
    inspector = inspect(connection)
    expected_tables = set(target_metadata.tables)
    actual_tables = set(inspector.get_table_names()) - {"alembic_version"}
    differences = []

    if actual_tables != expected_tables:
        differences.append({
            "kind": "tables",
            "missing": sorted(expected_tables - actual_tables),
            "unexpected": sorted(actual_tables - expected_tables),
        })

    for table_name in sorted(expected_tables & actual_tables):
        table = target_metadata.tables[table_name]
        actual_columns = {
            column["name"]: column
            for column in inspector.get_columns(table_name)
        }
        expected_columns = {column.name: column for column in table.columns}

        if set(actual_columns) != set(expected_columns):
            differences.append({
                "kind": "columns",
                "table": table_name,
                "missing": sorted(set(expected_columns) - set(actual_columns)),
                "unexpected": sorted(set(actual_columns) - set(expected_columns)),
            })

        primary_key_columns = set(
            inspector.get_pk_constraint(table_name).get("constrained_columns") or []
        )
        for column_name in sorted(set(actual_columns) & set(expected_columns)):
            actual = actual_columns[column_name]
            expected = expected_columns[column_name]
            if actual["type"]._type_affinity is not expected.type._type_affinity:
                differences.append({
                    "kind": "type",
                    "table": table_name,
                    "column": column_name,
                    "actual": str(actual["type"]),
                    "expected": str(expected.type),
                })
            if bool(actual["nullable"]) != bool(expected.nullable):
                if not (column_name in primary_key_columns and not expected.nullable):
                    differences.append({
                        "kind": "nullable",
                        "table": table_name,
                        "column": column_name,
                        "actual": actual["nullable"],
                        "expected": expected.nullable,
                    })
            expected_default = None
            if expected.server_default is not None:
                default_arg = expected.server_default.arg
                if hasattr(default_arg, "compile"):
                    expected_default = str(
                        default_arg.compile(dialect=connection.dialect)
                    )
                else:
                    expected_default = str(default_arg)
            if _normalize_sql(actual["default"]) != _normalize_sql(expected_default):
                differences.append({
                    "kind": "default",
                    "table": table_name,
                    "column": column_name,
                    "actual": actual["default"],
                    "expected": expected_default,
                })

        expected_pk_columns = [
            column.name
            for constraint in table.constraints
            if isinstance(constraint, PrimaryKeyConstraint)
            for column in constraint.columns
        ]
        actual_pk_columns = inspector.get_pk_constraint(table_name).get(
            "constrained_columns"
        ) or []
        if actual_pk_columns != expected_pk_columns:
            differences.append({
                "kind": "primary_key",
                "table": table_name,
                "actual": actual_pk_columns,
                "expected": expected_pk_columns,
            })

        expected_uniques = {
            tuple(column.name for column in constraint.columns)
            for constraint in table.constraints
            if isinstance(constraint, UniqueConstraint)
        }
        actual_uniques = {
            tuple(item["column_names"] or [])
            for item in inspector.get_unique_constraints(table_name)
        }
        if actual_uniques != expected_uniques:
            differences.append({
                "kind": "unique_constraints",
                "table": table_name,
                "actual": sorted(actual_uniques),
                "expected": sorted(expected_uniques),
            })

        expected_foreign_keys = {
            (
                tuple(element.parent.name for element in constraint.elements),
                tuple(element.column.table.name for element in constraint.elements),
                tuple(element.column.name for element in constraint.elements),
            )
            for constraint in table.constraints
            if isinstance(constraint, ForeignKeyConstraint)
        }
        actual_foreign_keys = {
            (
                tuple(item["constrained_columns"] or []),
                (item["referred_table"],),
                tuple(item["referred_columns"] or []),
            )
            for item in inspector.get_foreign_keys(table_name)
        }
        if actual_foreign_keys != expected_foreign_keys:
            differences.append({
                "kind": "foreign_keys",
                "table": table_name,
                "actual": sorted(actual_foreign_keys),
                "expected": sorted(expected_foreign_keys),
            })

        expected_checks = {
            _normalize_sql(constraint.sqltext)
            for constraint in table.constraints
            if isinstance(constraint, CheckConstraint)
        }
        actual_checks = {
            _normalize_sql(item["sqltext"])
            for item in inspector.get_check_constraints(table_name)
        }
        if actual_checks != expected_checks:
            differences.append({
                "kind": "check_constraints",
                "table": table_name,
                "actual": sorted(actual_checks),
                "expected": sorted(expected_checks),
            })

        expected_indexes = {
            (index.name, tuple(column.name for column in index.columns), index.unique)
            for index in table.indexes
        }
        actual_indexes = {
            (item["name"], tuple(item["column_names"] or []), item["unique"])
            for item in inspector.get_indexes(table_name)
        }
        if actual_indexes != expected_indexes:
            differences.append({
                "kind": "indexes",
                "table": table_name,
                "actual": sorted(actual_indexes),
                "expected": sorted(expected_indexes),
            })

    return differences


def _duplicate_alert_preflight(connection):
    duplicate_keys = connection.execute(
        select(
            alerts.c.event_id,
            alerts.c.rule_name,
            func.count(alerts.c.id).label("duplicate_count"),
        )
        .group_by(alerts.c.event_id, alerts.c.rule_name)
        .having(func.count(alerts.c.id) > 1)
        .order_by(alerts.c.event_id, alerts.c.rule_name)
    ).mappings().all()

    duplicate_groups = []
    for duplicate_key in duplicate_keys:
        alert_query = select(
            alerts.c.id,
            alerts.c.event_id,
            alerts.c.rule_name,
            alerts.c.title,
            alerts.c.description,
            alerts.c.severity,
            alerts.c.status,
            alerts.c.created_at,
        ).where(alerts.c.rule_name == duplicate_key["rule_name"])

        if duplicate_key["event_id"] is None:
            alert_query = alert_query.where(alerts.c.event_id.is_(None))
        else:
            alert_query = alert_query.where(
                alerts.c.event_id == duplicate_key["event_id"]
            )

        alert_rows = [
            dict(row)
            for row in connection.execute(
                alert_query.order_by(alerts.c.id)
            ).mappings().all()
        ]
        alert_ids = [row["id"] for row in alert_rows]

        evidence_rows = connection.execute(
            select(
                alert_evidence.c.alert_id,
                alert_evidence.c.event_id,
                alert_evidence.c.evidence_role,
                alert_evidence.c.linked_at,
            )
            .where(alert_evidence.c.alert_id.in_(alert_ids))
            .order_by(alert_evidence.c.alert_id, alert_evidence.c.event_id)
        ).mappings().all()

        association_rows = connection.execute(
            select(
                incident_alerts.c.alert_id,
                incident_alerts.c.incident_id,
                incident_alerts.c.linked_at,
                incidents.c.title.label("incident_title"),
                incidents.c.status.label("incident_status"),
            )
            .select_from(
                incident_alerts.join(
                    incidents,
                    incidents.c.id == incident_alerts.c.incident_id,
                )
            )
            .where(incident_alerts.c.alert_id.in_(alert_ids))
            .order_by(incident_alerts.c.alert_id, incident_alerts.c.incident_id)
        ).mappings().all()

        compared_fields = (
            "title",
            "description",
            "severity",
            "status",
            "created_at",
        )
        conflicts = {
            field: {
                str(row["id"]): row[field]
                for row in alert_rows
            }
            for field in compared_fields
            if len({row[field] for row in alert_rows}) > 1
        }

        duplicate_groups.append({
            "event_id": duplicate_key["event_id"],
            "rule_name": duplicate_key["rule_name"],
            "duplicate_count": duplicate_key["duplicate_count"],
            "unique_constraint_candidate": duplicate_key["event_id"] is not None,
            "conflicting_fields": conflicts,
            "alerts": alert_rows,
            "evidence_links": [dict(row) for row in evidence_rows],
            "incident_associations": [dict(row) for row in association_rows],
        })

    return {
        "backend": connection.dialect.name,
        "duplicate_group_count": len(duplicate_groups),
        "duplicate_alert_groups": duplicate_groups,
        "changed": False,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "command",
        choices=("schema", "duplicate-alerts"),
        help="read-only schema comparison or duplicate-alert report",
    )
    parser.add_argument(
        "--revision",
        choices=("head", "0001_baseline"),
        default="head",
        help=(
            "schema target for adoption checks; use 0001_baseline before "
            "stamping an existing baseline installation"
        ),
    )
    args = parser.parse_args()

    engine, connection = _read_only_connection()
    try:
        if args.command == "schema":
            report = _schema_preflight(connection, revision=args.revision)
            passed = report["schema_matches_metadata"]
            if connection.dialect.name == "sqlite":
                passed = passed and report["integrity_check"] == "ok"
                passed = passed and not report["foreign_key_issues"]
                passed = passed and not report["missing_autoincrement_tables"]
        else:
            report = _duplicate_alert_preflight(connection)
            passed = True

        print(json.dumps(report, indent=2, default=str))
        return 0 if passed else 1
    finally:
        connection.close()
        engine.dispose()


if __name__ == "__main__":
    raise SystemExit(main())
