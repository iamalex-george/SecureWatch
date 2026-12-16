"""Guarded alert-identity migration and relationship-preservation tests."""

import os
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parents[1]


def _environment(database_path):
    environment = os.environ.copy()
    environment.pop("DATABASE_URL", None)
    environment.pop("SECUREWATCH_SECRET_KEY", None)
    environment["SECUREWATCH_SQLITE_PATH"] = str(database_path)
    return environment


def _run_alembic(database_path, operation, revision):
    script = (
        "from alembic import command; from alembic.config import Config; "
        f"command.{operation}(Config('alembic.ini'), {revision!r})"
    )
    return subprocess.run(
        [sys.executable, "-c", script],
        cwd=PROJECT_ROOT,
        env=_environment(database_path),
        capture_output=True,
        text=True,
        check=False,
        timeout=60,
    )


def _create_baseline(database_path):
    result = _run_alembic(database_path, "upgrade", "0001_baseline")
    if result.returncode:
        raise AssertionError(result.stdout + result.stderr)


class AlertIdentityMigrationTests(unittest.TestCase):
    def test_duplicate_nonnull_keys_abort_without_changing_relationships(self):
        with tempfile.TemporaryDirectory(prefix="securewatch-alert-guard-") as directory:
            database_path = Path(directory) / "guard.db"
            _create_baseline(database_path)
            connection = sqlite3.connect(database_path)
            connection.execute("INSERT INTO security_events (id, source, event_timestamp) VALUES (11, 'fixture', '2025-01-01T00:00:00Z')")
            connection.execute("INSERT INTO incidents (id, title, severity) VALUES (21, 'Incident A', 'High')")
            connection.execute("INSERT INTO incidents (id, title, severity) VALUES (22, 'Incident B', 'Low')")
            connection.execute("INSERT INTO alerts (id, event_id, rule_name, title, severity) VALUES (31, 11, 'rule-x', 'Alert A', 'High')")
            connection.execute("INSERT INTO alerts (id, event_id, rule_name, title, severity) VALUES (32, 11, 'rule-x', 'Alert B', 'Low')")
            connection.execute("INSERT INTO alert_evidence (alert_id, event_id, evidence_role) VALUES (31, 11, 'trigger')")
            connection.execute("INSERT INTO incident_alerts (incident_id, alert_id) VALUES (21, 31)")
            connection.execute("INSERT INTO incident_alerts (incident_id, alert_id) VALUES (22, 32)")
            connection.commit()
            before = {
                table: connection.execute(f"SELECT * FROM {table} ORDER BY 1").fetchall()
                for table in ("alerts", "alert_evidence", "incident_alerts")
            }
            connection.close()

            result = _run_alembic(database_path, "upgrade", "head")
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("duplicate non-null", result.stderr)
            self.assertIn("31", result.stderr)
            self.assertIn("32", result.stderr)

            connection = sqlite3.connect(database_path)
            after = {
                table: connection.execute(f"SELECT * FROM {table} ORDER BY 1").fetchall()
                for table in before
            }
            self.assertEqual(after, before)
            self.assertEqual(
                connection.execute("SELECT version_num FROM alembic_version").fetchone()[0],
                "0001_baseline",
            )
            self.assertFalse(any(
                row[1] == "uq_alerts_event_id_rule_name"
                for row in connection.execute("PRAGMA index_list('alerts')")
            ))
            connection.close()

    def test_unique_identity_preserves_links_allows_nulls_and_downgrades_cleanly(self):
        with tempfile.TemporaryDirectory(prefix="securewatch-alert-index-") as directory:
            database_path = Path(directory) / "identity.db"
            _create_baseline(database_path)
            connection = sqlite3.connect(database_path)
            connection.execute("INSERT INTO security_events (id, source, event_timestamp) VALUES (11, 'fixture', '2025-01-01T00:00:00Z')")
            connection.execute("INSERT INTO incidents (id, title, severity) VALUES (21, 'Incident A', 'High')")
            connection.execute("INSERT INTO alerts (id, event_id, rule_name, title, severity) VALUES (31, 11, 'rule-x', 'Alert A', 'High')")
            connection.execute("INSERT INTO alert_evidence (alert_id, event_id, evidence_role) VALUES (31, 11, 'trigger')")
            connection.execute("INSERT INTO incident_alerts (incident_id, alert_id) VALUES (21, 31)")
            connection.commit()
            connection.close()

            result = _run_alembic(database_path, "upgrade", "head")
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

            connection = sqlite3.connect(database_path)
            indexes = connection.execute("PRAGMA index_list('alerts')").fetchall()
            self.assertTrue(any(
                row[1] == "uq_alerts_event_id_rule_name" and row[2] == 1
                for row in indexes
            ))
            connection.execute("INSERT INTO alerts (event_id, rule_name, title, severity) VALUES (NULL, 'nullable', 'Null A', 'Low')")
            connection.execute("INSERT INTO alerts (event_id, rule_name, title, severity) VALUES (NULL, 'nullable', 'Null B', 'Low')")
            connection.commit()
            with self.assertRaises(sqlite3.IntegrityError):
                connection.execute("INSERT INTO alerts (event_id, rule_name, title, severity) VALUES (11, 'rule-x', 'Duplicate', 'Low')")
            connection.rollback()
            self.assertEqual(
                connection.execute("SELECT id FROM alerts WHERE event_id=11 AND rule_name='rule-x'").fetchall(),
                [(31,)],
            )
            self.assertEqual(
                connection.execute("SELECT alert_id, event_id, evidence_role FROM alert_evidence").fetchall(),
                [(31, 11, "trigger")],
            )
            self.assertEqual(
                connection.execute("SELECT incident_id, alert_id FROM incident_alerts").fetchall(),
                [(21, 31)],
            )
            connection.close()

            result = _run_alembic(database_path, "downgrade", "0001_baseline")
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            connection = sqlite3.connect(database_path)
            self.assertFalse(any(
                row[1] == "uq_alerts_event_id_rule_name"
                for row in connection.execute("PRAGMA index_list('alerts')")
            ))
            self.assertEqual(connection.execute("SELECT COUNT(*) FROM alerts").fetchone()[0], 3)
            self.assertEqual(connection.execute("SELECT COUNT(*) FROM alert_evidence").fetchone()[0], 1)
            self.assertEqual(connection.execute("SELECT COUNT(*) FROM incident_alerts").fetchone()[0], 1)
            connection.close()


if __name__ == "__main__":
    unittest.main()
