"""Isolated Alembic baseline and adoption tests."""

import json
import os
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parent.parent
LEGACY_SCHEMA = """
CREATE TABLE security_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    source TEXT NOT NULL,
    event_timestamp TEXT NOT NULL,
    hostname TEXT,
    username TEXT,
    event_type TEXT,
    severity TEXT,
    description TEXT,
    raw_event TEXT,
    created_at TEXT DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id INTEGER,
    rule_name TEXT NOT NULL,
    title TEXT NOT NULL,
    description TEXT,
    severity TEXT NOT NULL,
    status TEXT DEFAULT 'Open',
    created_at TEXT DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (event_id) REFERENCES security_events(id)
);
CREATE TABLE incidents (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    title TEXT NOT NULL,
    severity TEXT NOT NULL,
    status TEXT DEFAULT 'Open',
    summary TEXT,
    opened_at TEXT DEFAULT CURRENT_TIMESTAMP,
    closed_at TEXT
);
CREATE TABLE incident_alerts (
    incident_id INTEGER NOT NULL,
    alert_id INTEGER NOT NULL,
    linked_at TEXT DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (incident_id, alert_id),
    FOREIGN KEY (incident_id) REFERENCES incidents(id),
    FOREIGN KEY (alert_id) REFERENCES alerts(id)
);
CREATE TABLE incident_notes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    incident_id INTEGER NOT NULL,
    note_type TEXT,
    note TEXT NOT NULL,
    created_at TEXT DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (incident_id) REFERENCES incidents(id)
);
CREATE TABLE alert_evidence (
    alert_id INTEGER NOT NULL,
    event_id INTEGER NOT NULL,
    evidence_role TEXT NOT NULL DEFAULT 'supporting',
    linked_at TEXT DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (alert_id, event_id),
    FOREIGN KEY (alert_id) REFERENCES alerts(id),
    FOREIGN KEY (event_id) REFERENCES security_events(id)
);
CREATE TABLE log_imports (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    filename TEXT NOT NULL,
    file_hash TEXT NOT NULL UNIQUE,
    source TEXT NOT NULL,
    processed_events INTEGER NOT NULL DEFAULT 0,
    failed_events INTEGER NOT NULL DEFAULT 0,
    saved_events INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL,
    imported_at TEXT DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE incident_investigations (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    incident_id INTEGER NOT NULL UNIQUE,
    analyst_name TEXT,
    investigation_summary TEXT,
    suspicious_indicators TEXT,
    potential_impact TEXT,
    recommended_actions TEXT,
    additional_observations TEXT,
    review_status TEXT NOT NULL DEFAULT 'Draft'
        CHECK (review_status IN ('Draft', 'Submitted for Review', 'Reviewed')),
    submitted_at TEXT,
    reviewer_name TEXT,
    review_notes TEXT,
    reviewed_at TEXT,
    created_at TEXT DEFAULT CURRENT_TIMESTAMP,
    updated_at TEXT DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (incident_id) REFERENCES incidents(id)
);
"""


def _environment(database_path=None, postgres_url=None):
    env = os.environ.copy()
    env.pop("SECUREWATCH_SECRET_KEY", None)
    env.pop("DATABASE_URL", None)
    env.pop("SECUREWATCH_SQLITE_PATH", None)
    if database_path is not None:
        env["SECUREWATCH_SQLITE_PATH"] = str(database_path)
    if postgres_url is not None:
        env["DATABASE_URL"] = postgres_url
    return env


def _run(script, env):
    return subprocess.run(
        [sys.executable, "-c", script],
        cwd=PROJECT_ROOT,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )


class AlembicBaselineTests(unittest.TestCase):
    def test_fresh_sqlite_upgrade_and_integrity_without_flask_secret(self):
        with tempfile.TemporaryDirectory(prefix="securewatch-alembic-fresh-") as temp_dir:
            database_path = Path(temp_dir) / "nested" / "fresh.db"
            env = _environment(database_path)
            script = """
from alembic import command
from alembic.config import Config
from sqlalchemy import inspect, text
from database.db import get_engine, dispose_engine
from database.models import metadata

command.upgrade(Config('alembic.ini'), 'head')
engine = get_engine()
inspector = inspect(engine)
expected = set(metadata.tables) | {'alembic_version'}
assert set(inspector.get_table_names()) == expected
assert not inspector.get_unique_constraints('alerts')
assert inspector.get_unique_constraints('log_imports')
assert inspector.get_unique_constraints('incident_investigations')
assert inspector.get_check_constraints('incident_investigations')
assert len(inspector.get_foreign_keys('incident_alerts')) == 2
with engine.connect() as connection:
    assert connection.execute(text('SELECT version_num FROM alembic_version')).scalar_one() == '0005_login_attempt_reservations'
    alert_indexes = {item['name']: item for item in inspector.get_indexes('alerts')}
    assert alert_indexes['uq_alerts_event_id_rule_name']['unique']
    assert alert_indexes['uq_alerts_event_id_rule_name']['column_names'] == ['event_id', 'rule_name']
    assert connection.exec_driver_sql('PRAGMA integrity_check').scalar_one() == 'ok'
    assert connection.exec_driver_sql('PRAGMA foreign_key_check').all() == []
    rows = connection.execute(text('SELECT name, sql FROM sqlite_master WHERE type=:kind'), {'kind': 'table'}).all()
    auto_tables = {name for name, ddl in rows if 'AUTOINCREMENT' in (ddl or '').upper()}
    assert auto_tables == {'security_events', 'alerts', 'incidents', 'incident_notes', 'log_imports', 'incident_investigations'}
with engine.begin() as connection:
    connection.exec_driver_sql("INSERT INTO security_events (id, source, event_timestamp) VALUES (900, 'fixture', '2025-01-01T00:00:00Z')")
    connection.exec_driver_sql('DELETE FROM security_events WHERE id=900')
    generated_id = connection.exec_driver_sql("INSERT INTO security_events (source, event_timestamp) VALUES ('fixture', '2025-01-01T00:00:00Z')").lastrowid
    assert generated_id > 900, generated_id
    connection.exec_driver_sql("INSERT INTO security_events (source, event_timestamp) VALUES ('preservation-fixture', '2025-01-02T00:00:00Z')")
dispose_engine()
"""
            result = _run(script, env)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

            preflight = subprocess.run(
                [sys.executable, "scripts/database_preflight.py", "schema"],
                cwd=PROJECT_ROOT,
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(preflight.returncode, 0, preflight.stdout + preflight.stderr)
            report = json.loads(preflight.stdout)
            self.assertTrue(report["schema_matches_metadata"])

            downgrade_script = """
from alembic import command
from alembic.config import Config
from sqlalchemy import inspect, text
from database.db import get_engine, dispose_engine
command.downgrade(Config('alembic.ini'), '0003_utc_timestamp_defaults')
engine = get_engine()
assert 'login_rate_limits' not in inspect(engine).get_table_names()
assert 'login_rate_limit_reservations' not in inspect(engine).get_table_names()
with engine.connect() as connection:
    assert connection.execute(text(\"SELECT COUNT(*) FROM security_events WHERE source='preservation-fixture'\")).scalar_one() == 1
dispose_engine()
"""
            downgraded = _run(downgrade_script, env)
            self.assertEqual(downgraded.returncode, 0, downgraded.stdout + downgraded.stderr)
            self.assertEqual(report["integrity_check"], "ok")

    def test_application_database_configuration_names_remain_available(self):
        with tempfile.TemporaryDirectory(prefix="securewatch-config-compat-") as temp_dir:
            database_path = Path(temp_dir) / "config.db"
            env = _environment(database_path)
            env["SECUREWATCH_SECRET_KEY"] = "test-only-secret"
            result = _run(
                """
import config
from database import settings
for name in ('DATABASE_BACKEND', 'DATABASE_CONNECT_TIMEOUT', 'DATABASE_DIR', 'DATABASE_PATH', 'DATABASE_PREPARE_THRESHOLD', 'DATABASE_SSLMODE', 'DATABASE_URL', 'DATABASE_URL_CONFIGURED'):
    assert getattr(config, name) == getattr(settings, name), name
""",
                env,
            )
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_protected_repository_databases_are_refused_before_connecting(self):
        script = """
from alembic import command
from alembic.config import Config
command.upgrade(Config('alembic.ini'), 'head')
"""
        result = _run(script, _environment())
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("refusing to migrate", result.stderr)

        preflight = subprocess.run(
            [sys.executable, "scripts/database_preflight.py", "schema"],
            cwd=PROJECT_ROOT,
            env=_environment(),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertNotEqual(preflight.returncode, 0)
        self.assertIn("refuses to open", preflight.stderr)

    def test_legacy_schema_preflight_then_explicit_stamp_preserves_data(self):
        with tempfile.TemporaryDirectory(prefix="securewatch-alembic-legacy-") as temp_dir:
            database_path = Path(temp_dir) / "legacy.db"
            connection = sqlite3.connect(database_path)
            connection.executescript(LEGACY_SCHEMA)
            connection.execute(
                "INSERT INTO security_events (id, source, event_timestamp) VALUES (41, 'fixture', '2025-01-01T00:00:00Z')"
            )
            connection.execute(
                "INSERT INTO alerts (id, event_id, rule_name, title, severity) VALUES (73, 41, 'rule-a', 'Alert A', 'High')"
            )
            connection.execute(
                "INSERT INTO incidents (id, title, severity) VALUES (12, 'Incident A', 'High')"
            )
            connection.execute(
                "INSERT INTO incident_alerts (incident_id, alert_id) VALUES (12, 73)"
            )
            connection.execute(
                "INSERT INTO alert_evidence (alert_id, event_id, evidence_role) VALUES (73, 41, 'trigger')"
            )
            connection.execute(
                "INSERT INTO incident_notes (id, incident_id, note) VALUES (9, 12, 'fixture note')"
            )
            connection.execute(
                "INSERT INTO log_imports (id, filename, file_hash, source, status) VALUES (19, 'fixture.jsonl', 'hash-1', 'fixture', 'completed')"
            )
            connection.execute(
                "INSERT INTO incident_investigations (id, incident_id, review_status) VALUES (3, 12, 'Draft')"
            )
            connection.commit()
            before = {
                table: connection.execute(f"SELECT * FROM {table} ORDER BY 1").fetchall()
                for table in (
                    "security_events", "alerts", "incidents", "incident_alerts",
                    "incident_notes", "alert_evidence", "log_imports",
                    "incident_investigations",
                )
            }
            connection.close()

            env = _environment(database_path)
            preflight = subprocess.run(
                [sys.executable, "scripts/database_preflight.py", "schema", "--revision", "0001_baseline"],
                cwd=PROJECT_ROOT,
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(preflight.returncode, 0, preflight.stdout + preflight.stderr)
            self.assertTrue(json.loads(preflight.stdout)["schema_matches_metadata"])

            stamp_script = """
from alembic import command
from alembic.config import Config
command.stamp(Config('alembic.ini'), '0001_baseline')
command.upgrade(Config('alembic.ini'), 'head')
"""
            stamped = _run(stamp_script, env)
            self.assertEqual(stamped.returncode, 0, stamped.stdout + stamped.stderr)

            connection = sqlite3.connect(database_path)
            after = {
                table: connection.execute(f"SELECT * FROM {table} ORDER BY 1").fetchall()
                for table in before
            }
            self.assertEqual(after, before)
            self.assertEqual(
                connection.execute("SELECT version_num FROM alembic_version").fetchone()[0],
                "0005_login_attempt_reservations",
            )
            self.assertEqual(connection.execute("PRAGMA integrity_check").fetchone()[0], "ok")
            self.assertEqual(connection.execute("PRAGMA foreign_key_check").fetchall(), [])
            connection.close()

    def test_duplicate_alert_preflight_reports_links_without_changing_rows(self):
        with tempfile.TemporaryDirectory(prefix="securewatch-alert-preflight-") as temp_dir:
            database_path = Path(temp_dir) / "duplicates.db"
            connection = sqlite3.connect(database_path)
            connection.executescript(LEGACY_SCHEMA)
            connection.execute(
                "INSERT INTO security_events (id, source, event_timestamp) VALUES (41, 'fixture', '2025-01-01T00:00:00Z')"
            )
            connection.execute("INSERT INTO incidents (id, title, severity) VALUES (12, 'Incident A', 'High')")
            connection.execute("INSERT INTO incidents (id, title, severity) VALUES (13, 'Incident B', 'Medium')")
            connection.execute("INSERT INTO alerts (id, event_id, rule_name, title, severity, status) VALUES (73, 41, 'rule-a', 'Alert A', 'High', 'Open')")
            connection.execute("INSERT INTO alerts (id, event_id, rule_name, title, severity, status) VALUES (74, 41, 'rule-a', 'Alert B', 'Medium', 'Closed')")
            connection.execute("INSERT INTO incident_alerts (incident_id, alert_id) VALUES (12, 73)")
            connection.execute("INSERT INTO incident_alerts (incident_id, alert_id) VALUES (13, 74)")
            connection.execute("INSERT INTO alert_evidence (alert_id, event_id, evidence_role) VALUES (73, 41, 'trigger')")
            connection.commit()
            counts_before = (
                connection.execute("SELECT COUNT(*) FROM alerts").fetchone()[0],
                connection.execute("SELECT COUNT(*) FROM incident_alerts").fetchone()[0],
                connection.execute("SELECT COUNT(*) FROM alert_evidence").fetchone()[0],
            )
            connection.close()

            report_result = subprocess.run(
                [sys.executable, "scripts/database_preflight.py", "duplicate-alerts"],
                cwd=PROJECT_ROOT,
                env=_environment(database_path),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(report_result.returncode, 0, report_result.stdout + report_result.stderr)
            report = json.loads(report_result.stdout)
            self.assertEqual(report["duplicate_group_count"], 1)
            group = report["duplicate_alert_groups"][0]
            self.assertEqual(group["conflicting_fields"]["title"], {"73": "Alert A", "74": "Alert B"})
            self.assertEqual(len(group["evidence_links"]), 1)
            self.assertEqual(len(group["incident_associations"]), 2)
            self.assertFalse(report["changed"])

            connection = sqlite3.connect(database_path)
            counts_after = (
                connection.execute("SELECT COUNT(*) FROM alerts").fetchone()[0],
                connection.execute("SELECT COUNT(*) FROM incident_alerts").fetchone()[0],
                connection.execute("SELECT COUNT(*) FROM alert_evidence").fetchone()[0],
            )
            self.assertEqual(counts_after, counts_before)
            connection.close()

    def test_postgresql_offline_baseline_compiles(self):
        # Explicit placeholders only: offline SQL rendering never connects.
        with tempfile.TemporaryDirectory(prefix="securewatch-alembic-pg-sql-") as temp_dir:
            output = Path(temp_dir) / "baseline.sql"
            env = _environment(
                postgres_url="postgresql://TEST_USER:TEST_PASSWORD@127.0.0.1/securewatch_test_offline"
            )
            result = subprocess.run(
                [sys.executable, "-m", "alembic", "-c", "alembic.ini", "upgrade", "head", "--sql"],
                cwd=PROJECT_ROOT,
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            output.write_text(result.stdout, encoding="utf-8")
            sql = output.read_text(encoding="utf-8")
            self.assertIn("CREATE TABLE security_events", sql)
            self.assertIn("SERIAL", sql)
            self.assertIn("ck_incident_investigations_review_status", sql)
            self.assertNotIn("UNIQUE (event_id, rule_name)", sql)


if __name__ == "__main__":
    unittest.main()
