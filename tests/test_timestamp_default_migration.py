"""Migration-level UTC default and SQLite schema-preservation tests."""

import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import unittest

from tests.test_alembic_migrations import LEGACY_SCHEMA, PROJECT_ROOT


TARGETS = {
    "security_events": ("created_at",),
    "alerts": ("created_at",),
    "incidents": ("opened_at",),
    "incident_alerts": ("linked_at",),
    "incident_notes": ("created_at",),
    "alert_evidence": ("linked_at",),
    "log_imports": ("imported_at",),
    "incident_investigations": ("created_at", "updated_at"),
}
AUTO_TABLES = {
    "security_events", "alerts", "incidents", "incident_notes",
    "log_imports", "incident_investigations",
}
NEW_DEFAULT = "(strftime('%Y-%m-%dT%H:%M:%f000Z', 'now'))"


def _environment(database_path):
    env = os.environ.copy()
    env.pop("DATABASE_URL", None)
    env.pop("SECUREWATCH_SQLITE_PATH", None)
    env["SECUREWATCH_SQLITE_PATH"] = str(database_path)
    env.pop("SECUREWATCH_SECRET_KEY", None)
    return env


def _run(script, database_path):
    resolved_path = Path(database_path).resolve()
    if not tempfile.gettempdir() in str(resolved_path):
        raise AssertionError(f"Refusing non-temporary migration target: {resolved_path}")
    protected = {
        (PROJECT_ROOT / "database" / "securewatch.db").resolve(),
        (PROJECT_ROOT / "database" / "securewatch-demo-seed.db").resolve(),
    }
    if resolved_path in protected:
        raise AssertionError(f"Refusing protected migration target: {resolved_path}")
    return subprocess.run(
        [sys.executable, "-c", script],
        cwd=PROJECT_ROOT,
        env=_environment(resolved_path),
        capture_output=True,
        text=True,
        check=False,
    )


def _migrate(database_path, action, revision):
    script = f"""
from alembic import command
from alembic.config import Config
command.{action}(Config('alembic.ini'), {revision!r})
"""
    return _run(script, database_path)


def _create_baseline(database_path):
    connection = sqlite3.connect(database_path)
    connection.execute("PRAGMA foreign_keys=ON")
    connection.executescript(LEGACY_SCHEMA)
    connection.execute(
        "INSERT INTO security_events (id, source, event_timestamp, created_at) "
        "VALUES (41, 'fixture', 'naive', '2020-01-02 03:04:05')"
    )
    connection.execute(
        "INSERT INTO alerts (id, event_id, rule_name, title, severity, created_at) "
        "VALUES (73, 41, 'rule-a', 'Alert A', 'High', '2021-02-03T04:05:06+05:30')"
    )
    connection.execute(
        "INSERT INTO incidents (id, title, severity, opened_at) "
        "VALUES (12, 'Incident A', 'High', '2022-03-04 05:06:07')"
    )
    connection.execute("INSERT INTO incident_alerts (incident_id, alert_id, linked_at) VALUES (12, 73, 'link legacy')")
    connection.execute("INSERT INTO alert_evidence (alert_id, event_id, evidence_role, linked_at) VALUES (73, 41, 'trigger', 'evidence legacy')")
    connection.execute("INSERT INTO incident_notes (id, incident_id, note, created_at) VALUES (9, 12, 'fixture note', 'note legacy')")
    connection.execute("INSERT INTO log_imports (id, filename, file_hash, source, status, imported_at) VALUES (19, 'fixture.jsonl', 'hash-1', 'fixture', 'completed', 'import legacy')")
    connection.execute("INSERT INTO incident_investigations (id, incident_id, review_status, created_at, updated_at) VALUES (3, 12, 'Draft', 'investigation legacy', 'update legacy')")

    # Set representative AUTOINCREMENT high-water marks without leaving rows.
    for table, high_water in zip(sorted(AUTO_TABLES), (141, 173, 112, 119, 159, 103)):
        connection.execute(
            "UPDATE sqlite_sequence SET seq=? WHERE name=?",
            (high_water, table),
        )
    connection.commit()
    return connection


def _rows(connection):
    tables = (
        "security_events", "alerts", "incidents", "incident_alerts",
        "incident_notes", "alert_evidence", "log_imports",
        "incident_investigations",
    )
    return {
        table: connection.execute(f'SELECT * FROM "{table}" ORDER BY rowid').fetchall()
        for table in tables
    }


def _schema_objects(connection):
    return connection.execute(
        "SELECT type, name, tbl_name, sql FROM sqlite_schema "
        "WHERE name NOT LIKE 'sqlite_%' AND name != 'alembic_version' "
        "ORDER BY type, name"
    ).fetchall()


def _normalize_new_defaults(schema_objects):
    return [
        (
            kind,
            name,
            table,
            (sql or "").replace(NEW_DEFAULT, "CURRENT_TIMESTAMP")
            if kind == "table" else sql,
        )
        for kind, name, table, sql in schema_objects
    ]


def _sequence(connection):
    return connection.execute(
        "SELECT name, seq FROM sqlite_sequence ORDER BY name"
    ).fetchall()


def _foreign_keys(connection):
    tables = [row[0] for row in connection.execute(
        "SELECT name FROM sqlite_schema WHERE type='table' "
        "AND name NOT LIKE 'sqlite_%' ORDER BY name"
    )]
    return {
        table: connection.execute(f'PRAGMA foreign_key_list("{table}")').fetchall()
        for table in tables if table != "alembic_version"
    }


def _indexes(connection):
    tables = [row[0] for row in connection.execute(
        "SELECT name FROM sqlite_schema WHERE type='table' "
        "AND name NOT LIKE 'sqlite_%' ORDER BY name"
    )]
    return {
        table: (
            connection.execute(f'PRAGMA index_list("{table}")').fetchall(),
            {
                row[1]: connection.execute(f'PRAGMA index_info("{row[1]}")').fetchall()
                for row in connection.execute(f'PRAGMA index_list("{table}")')
            },
        )
        for table in tables
    }


def _assert_integrity(test, connection):
    test.assertEqual(connection.execute("PRAGMA integrity_check").fetchone()[0], "ok")
    test.assertEqual(connection.execute("PRAGMA foreign_key_check").fetchall(), [])
    test.assertEqual(connection.execute("PRAGMA foreign_keys").fetchone()[0], 1)


def _assert_defaults(test, connection, expression):
    for table, columns in TARGETS.items():
        sql = connection.execute(
            "SELECT sql FROM sqlite_schema WHERE type='table' AND name=?", (table,)
        ).fetchone()[0]
        for column in columns:
            if expression == "old":
                test.assertRegex(sql, rf'(?is)(?:"{column}"|{column})\s+TEXT\s+DEFAULT\s+CURRENT_TIMESTAMP')
            else:
                test.assertRegex(sql, rf"(?is)(?:\"{column}\"|{column})\s+TEXT\s+DEFAULT\s+\(strftime\('%Y-%m-%dT%H:%M:%f000Z',\s*'now'\)\)")


class TimestampDefaultMigrationTests(unittest.TestCase):
    def test_fresh_upgrade_direct_sql_defaults_and_head_metadata(self):
        with tempfile.TemporaryDirectory(prefix="securewatch-utc-fresh-") as directory:
            path = Path(directory) / "fresh.db"
            result = _migrate(path, "upgrade", "head")
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            connection = sqlite3.connect(path)
            connection.execute("PRAGMA foreign_keys=ON")
            _assert_defaults(self, connection, "new")

            connection.execute("INSERT INTO security_events(source,event_timestamp) VALUES('src','fixture')")
            event_id = connection.execute("SELECT last_insert_rowid()").fetchone()[0]
            connection.execute("INSERT INTO incidents(title,severity) VALUES('case','Low')")
            incident_id = connection.execute("SELECT last_insert_rowid()").fetchone()[0]
            connection.execute("INSERT INTO alerts(event_id,rule_name,title,severity) VALUES(?,?,?,?)", (event_id, "rule", "alert", "Low"))
            alert_id = connection.execute("SELECT last_insert_rowid()").fetchone()[0]
            connection.execute("INSERT INTO incident_alerts(incident_id,alert_id) VALUES(?,?)", (incident_id, alert_id))
            connection.execute("INSERT INTO incident_notes(incident_id,note) VALUES(?,?)", (incident_id, "note"))
            connection.execute("INSERT INTO alert_evidence(alert_id,event_id) VALUES(?,?)", (alert_id, event_id))
            connection.execute("INSERT INTO log_imports(filename,file_hash,source,status) VALUES('f','h','s','ok')")
            connection.execute("INSERT INTO incident_investigations(incident_id) VALUES(?)", (incident_id,))
            generated = {
                "security_events": (event_id, "created_at"),
                "alerts": (alert_id, "created_at"),
                "incidents": (incident_id, "opened_at"),
                "incident_alerts": ((incident_id, alert_id), "linked_at"),
                "incident_notes": (connection.execute("SELECT id FROM incident_notes").fetchone()[0], "created_at"),
                "alert_evidence": ((alert_id, event_id), "linked_at"),
                "log_imports": (connection.execute("SELECT id FROM log_imports").fetchone()[0], "imported_at"),
                "incident_investigations": (connection.execute("SELECT id FROM incident_investigations").fetchone()[0], "created_at"),
            }
            for table, (key, column) in generated.items():
                if isinstance(key, tuple):
                    value = connection.execute(
                        f'SELECT "{column}" FROM "{table}" WHERE rowid=(SELECT max(rowid) FROM "{table}")'
                    ).fetchone()[0]
                else:
                    value = connection.execute(f'SELECT "{column}" FROM "{table}" WHERE id=?', (key,)).fetchone()[0]
                self.assertRegex(value, r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{6}Z$")
                self.assertRegex(value, r"\.\d{3}000Z$")
            updated = connection.execute("SELECT updated_at FROM incident_investigations").fetchone()[0]
            self.assertRegex(updated, r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{6}Z$")
            _assert_integrity(self, connection)
            connection.commit()
            connection.close()

            # Read-only preflight compares the migrated Alembic schema to head metadata.
            preflight = subprocess.run(
                [sys.executable, "scripts/database_preflight.py", "schema"],
                cwd=PROJECT_ROOT,
                env=_environment(path),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(preflight.returncode, 0, preflight.stdout + preflight.stderr)

    def test_baseline_adoption_preserves_all_rows_schema_and_sequences(self):
        with tempfile.TemporaryDirectory(prefix="securewatch-utc-baseline-") as directory:
            path = Path(directory) / "baseline.db"
            connection = _create_baseline(path)
            initial_rows = _rows(connection)
            initial_sequences = _sequence(connection)
            initial_fks = _foreign_keys(connection)
            initial_indexes = _indexes(connection)
            connection.close()

            preflight = subprocess.run(
                [sys.executable, "scripts/database_preflight.py", "schema", "--revision", "0001_baseline"],
                cwd=PROJECT_ROOT, env=_environment(path), capture_output=True, text=True, check=False,
            )
            self.assertEqual(preflight.returncode, 0, preflight.stdout + preflight.stderr)

            stamp_and_2 = _run("""
from alembic import command
from alembic.config import Config
c=Config('alembic.ini')
command.stamp(c, '0001_baseline')
command.upgrade(c, '0002_alert_identity')
""", path)
            self.assertEqual(stamp_and_2.returncode, 0, stamp_and_2.stdout + stamp_and_2.stderr)
            connection = sqlite3.connect(path)
            rows_at_2 = _rows(connection)
            sequences_at_2 = _sequence(connection)
            fks_at_2 = _foreign_keys(connection)
            indexes_at_2 = _indexes(connection)
            schema_at_2 = _schema_objects(connection)
            connection.close()

            upgraded = _migrate(path, "upgrade", "head")
            self.assertEqual(upgraded.returncode, 0, upgraded.stdout + upgraded.stderr)
            connection = sqlite3.connect(path)
            connection.execute("PRAGMA foreign_keys=ON")
            _assert_defaults(self, connection, "new")
            self.assertEqual(_rows(connection), rows_at_2)
            self.assertEqual(_sequence(connection), sequences_at_2)
            current_foreign_keys = _foreign_keys(connection)
            current_foreign_keys.pop("login_rate_limits", None)
            current_foreign_keys.pop("login_rate_limit_reservations", None)
            self.assertEqual(current_foreign_keys, fks_at_2)
            current_indexes = _indexes(connection)
            current_indexes.pop("login_rate_limits", None)
            current_indexes.pop("login_rate_limit_reservations", None)
            self.assertEqual(current_indexes, indexes_at_2)
            current_schema = [
                item for item in _schema_objects(connection)
                if item[2] not in {
                    "login_rate_limits",
                    "login_rate_limit_reservations",
                }
            ]
            self.assertEqual(_normalize_new_defaults(current_schema), schema_at_2)
            for table in AUTO_TABLES:
                ddl = connection.execute("SELECT sql FROM sqlite_schema WHERE name=?", (table,)).fetchone()[0]
                self.assertIn("AUTOINCREMENT", ddl.upper())
            self.assertEqual(connection.execute("SELECT id, created_at FROM security_events WHERE id=41").fetchone(), (41, "2020-01-02 03:04:05"))
            self.assertEqual(connection.execute("SELECT created_at FROM alerts WHERE id=73").fetchone()[0], "2021-02-03T04:05:06+05:30")
            self.assertEqual(_rows(connection), initial_rows)
            self.assertEqual(_sequence(connection), initial_sequences)
            final_foreign_keys = _foreign_keys(connection)
            final_foreign_keys.pop("login_rate_limits", None)
            final_foreign_keys.pop("login_rate_limit_reservations", None)
            self.assertEqual(final_foreign_keys, initial_fks)
            final_indexes = _indexes(connection)
            final_indexes.pop("login_rate_limits", None)
            final_indexes.pop("login_rate_limit_reservations", None)
            self.assertEqual(final_indexes, indexes_at_2)
            _assert_integrity(self, connection)

            # New generated IDs must advance beyond the captured high-water marks.
            seq_map = dict(initial_sequences)
            connection.execute("BEGIN")
            connection.execute("INSERT INTO security_events(source,event_timestamp) VALUES('generated','x')")
            self.assertGreater(connection.execute("SELECT last_insert_rowid()").fetchone()[0], seq_map["security_events"])
            connection.execute("INSERT INTO incidents(title,severity) VALUES('generated','Low')")
            next_incident = connection.execute("SELECT last_insert_rowid()").fetchone()[0]
            self.assertGreater(next_incident, seq_map["incidents"])
            connection.execute("INSERT INTO alerts(rule_name,title,severity) VALUES('generated','generated','Low')")
            self.assertGreater(connection.execute("SELECT last_insert_rowid()").fetchone()[0], seq_map["alerts"])
            connection.execute("INSERT INTO incident_notes(incident_id,note) VALUES(12,'generated')")
            self.assertGreater(connection.execute("SELECT last_insert_rowid()").fetchone()[0], seq_map["incident_notes"])
            connection.execute("INSERT INTO log_imports(filename,file_hash,source,status) VALUES('g','g','g','ok')")
            self.assertGreater(connection.execute("SELECT last_insert_rowid()").fetchone()[0], seq_map["log_imports"])
            connection.execute("INSERT INTO incident_investigations(incident_id) VALUES(?)", (next_incident,))
            self.assertGreater(connection.execute("SELECT last_insert_rowid()").fetchone()[0], seq_map["incident_investigations"])
            connection.rollback()
            connection.close()

            head_preflight = subprocess.run(
                [sys.executable, "scripts/database_preflight.py", "schema"],
                cwd=PROJECT_ROOT, env=_environment(path), capture_output=True, text=True, check=False,
            )
            self.assertEqual(head_preflight.returncode, 0, head_preflight.stdout + head_preflight.stderr)

    def test_downgrade_restores_exact_baseline_defaults_and_data(self):
        with tempfile.TemporaryDirectory(prefix="securewatch-utc-down-") as directory:
            path = Path(directory) / "down.db"
            created = _create_baseline(path)
            before_rows = _rows(created)
            before_seq = _sequence(created)
            created.close()
            prep = _run("""
from alembic import command
from alembic.config import Config
c=Config('alembic.ini'); command.stamp(c,'0001_baseline'); command.upgrade(c,'0002_alert_identity')
""", path)
            self.assertEqual(prep.returncode, 0, prep.stdout + prep.stderr)
            at_2 = sqlite3.connect(path)
            schema_at_2 = _schema_objects(at_2)
            rows_at_2 = _rows(at_2)
            sequence_at_2 = _sequence(at_2)
            at_2.close()
            upgraded = _migrate(path, "upgrade", "head")
            self.assertEqual(upgraded.returncode, 0, upgraded.stdout + upgraded.stderr)
            result = _migrate(path, "downgrade", "0002_alert_identity")
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            connection = sqlite3.connect(path)
            connection.execute("PRAGMA foreign_keys=ON")
            _assert_defaults(self, connection, "old")
            self.assertEqual(_rows(connection), before_rows)
            self.assertEqual(_sequence(connection), before_seq)
            self.assertEqual(_schema_objects(connection), schema_at_2)
            self.assertEqual(_rows(connection), rows_at_2)
            self.assertEqual(_sequence(connection), sequence_at_2)
            _assert_integrity(self, connection)
            connection.close()

    def test_expected_definition_guards_and_midpoint_rollback(self):
        cases = (
            ("unexpected", "created_at TEXT DEFAULT CURRENT_TIMESTAMP", "created_at TEXT DEFAULT 'old'"),
            ("missing", "created_at TEXT DEFAULT CURRENT_TIMESTAMP", "legacy_created_at TEXT DEFAULT CURRENT_TIMESTAMP"),
        )
        for label, old, new in cases:
            with self.subTest(label=label), tempfile.TemporaryDirectory(prefix=f"securewatch-utc-{label}-") as directory:
                path = Path(directory) / "guard.db"
                prepared = _migrate(path, "upgrade", "0002_alert_identity")
                self.assertEqual(prepared.returncode, 0, prepared.stdout + prepared.stderr)
                connection = sqlite3.connect(path)
                connection.execute("PRAGMA writable_schema=ON")
                sql = connection.execute("SELECT sql FROM sqlite_schema WHERE name='security_events'").fetchone()[0]
                self.assertIn(old, sql)
                connection.execute("UPDATE sqlite_schema SET sql=? WHERE name='security_events'", (sql.replace(old, new, 1),))
                next_version = connection.execute("PRAGMA schema_version").fetchone()[0] + 1
                connection.execute(f"PRAGMA schema_version={next_version}")
                connection.execute("PRAGMA writable_schema=OFF")
                connection.commit()
                connection.close()
                before = sqlite3.connect(path)
                before_schema = _schema_objects(before)
                before_rows = _rows(before)
                before.close()
                rejected = _migrate(path, "upgrade", "head")
                self.assertNotEqual(rejected.returncode, 0)
                after = sqlite3.connect(path)
                self.assertEqual(_schema_objects(after), before_schema)
                self.assertEqual(_rows(after), before_rows)
                self.assertEqual(after.execute("PRAGMA integrity_check").fetchone()[0], "ok")
                after.close()

        # An ambiguous duplicate column clause is rejected before any edit.
        sys.path.insert(0, str(PROJECT_ROOT))
        from importlib.util import module_from_spec, spec_from_file_location
        module_path = PROJECT_ROOT / "migrations" / "versions" / "0003_utc_timestamp_defaults.py"
        spec = spec_from_file_location("timestamp_migration_under_test", module_path)
        migration = module_from_spec(spec)
        spec.loader.exec_module(migration)
        with self.assertRaisesRegex(RuntimeError, "found 2"):
            migration._replace_column_default(
                "CREATE TABLE t (created_at TEXT DEFAULT CURRENT_TIMESTAMP, created_at TEXT DEFAULT CURRENT_TIMESTAMP)",
                "t", "created_at", "upgrade",
            )

        # Fail after four schema writes and ensure Alembic's transaction rolls them back.
        with tempfile.TemporaryDirectory(prefix="securewatch-utc-midpoint-") as directory:
            path = Path(directory) / "midpoint.db"
            prepared = _migrate(path, "upgrade", "0002_alert_identity")
            self.assertEqual(prepared.returncode, 0, prepared.stdout + prepared.stderr)
            fail_script = """
import importlib.util
from pathlib import Path
from alembic.migration import MigrationContext
from alembic.operations import Operations
from database.db import get_engine, dispose_engine
p=Path('migrations/versions/0003_utc_timestamp_defaults.py')
s=importlib.util.spec_from_file_location('migration_under_test',p); m=importlib.util.module_from_spec(s); s.loader.exec_module(m)
engine=get_engine()
with engine.connect() as c:
    tx=c.begin()
    def snap():
        schema=c.exec_driver_sql("SELECT type,name,tbl_name,sql FROM sqlite_schema WHERE name NOT LIKE 'sqlite_%' AND name!='alembic_version' ORDER BY type,name").all()
        rows={name:c.exec_driver_sql(f'SELECT * FROM "{name}" ORDER BY rowid').all() for name in ('security_events','alerts','incidents','incident_alerts','incident_notes','alert_evidence','log_imports','incident_investigations')}
        seq=c.exec_driver_sql('SELECT name,seq FROM sqlite_sequence ORDER BY name').all()
        version=c.exec_driver_sql('PRAGMA schema_version').scalar_one()
        return schema,rows,seq,version
    before=snap()
    original=m._replace_column_default
    count={'n':0}
    def fail_midpoint(*args):
        count['n']+=1
        if count['n']==14: raise RuntimeError('injected midpoint failure')
        return original(*args)
    m._replace_column_default=fail_midpoint
    try:
        with Operations.context(MigrationContext.configure(c)):
            m.upgrade()
    except RuntimeError as e:
        assert 'injected midpoint failure' in str(e)
        assert c.exec_driver_sql('PRAGMA writable_schema').scalar_one()==0
        tx.rollback()
    else: raise AssertionError('midpoint injection did not fail')
    assert snap()==before
    assert c.exec_driver_sql('PRAGMA integrity_check').scalar_one()=='ok'
    assert c.exec_driver_sql('PRAGMA foreign_key_check').all()==[]
dispose_engine()
"""
            failed = _run(fail_script, path)
            self.assertEqual(failed.returncode, 0, failed.stdout + failed.stderr)
            still_at_2 = sqlite3.connect(path)
            still_at_2.execute("PRAGMA foreign_keys=ON")
            self.assertEqual(still_at_2.execute("SELECT version_num FROM alembic_version").fetchone()[0], "0002_alert_identity")
            _assert_defaults(self, still_at_2, "old")
            _assert_integrity(self, still_at_2)
            still_at_2.close()

    def test_malformed_expression_and_explicit_rollback_recover(self):
        with tempfile.TemporaryDirectory(prefix="securewatch-utc-malformed-") as directory:
            path = Path(directory) / "malformed.db"
            prepared = _migrate(path, "upgrade", "0002_alert_identity")
            self.assertEqual(prepared.returncode, 0, prepared.stdout + prepared.stderr)
            script = """
import importlib.util
from pathlib import Path
from alembic.migration import MigrationContext
from alembic.operations import Operations
from database.db import get_engine, dispose_engine
p=Path('migrations/versions/0003_utc_timestamp_defaults.py')
s=importlib.util.spec_from_file_location('migration_under_test',p); m=importlib.util.module_from_spec(s); s.loader.exec_module(m)
m.SQLITE_UTC_DEFAULT="('x' ||)"
validate=m._validate_sqlite_definitions
calls={'n':0}
def validate_old_then_force_parse(connection,direction):
    calls['n']+=1
    if calls['n']==1: return validate(connection,direction)
m._validate_sqlite_definitions=validate_old_then_force_parse
engine=get_engine()
with engine.connect() as c:
    tx=c.begin()
    def snap():
        schema=c.exec_driver_sql("SELECT type,name,tbl_name,sql FROM sqlite_schema WHERE name NOT LIKE 'sqlite_%' AND name!='alembic_version' ORDER BY type,name").all()
        rows={name:c.exec_driver_sql(f'SELECT * FROM "{name}" ORDER BY rowid').all() for name in ('security_events','alerts','incidents','incident_alerts','incident_notes','alert_evidence','log_imports','incident_investigations')}
        seq=c.exec_driver_sql('SELECT name,seq FROM sqlite_sequence ORDER BY name').all()
        version=c.exec_driver_sql('PRAGMA schema_version').scalar_one()
        return schema,rows,seq,version
    before=snap()
    try:
        with Operations.context(MigrationContext.configure(c)): m.upgrade()
    except Exception:
        assert c.exec_driver_sql('PRAGMA writable_schema').scalar_one()==0
        tx.rollback()
    else: raise AssertionError('malformed expression accepted')
    assert snap()==before
    assert c.exec_driver_sql('PRAGMA integrity_check').scalar_one()=='ok'
    assert c.exec_driver_sql('PRAGMA foreign_key_check').all()==[]
dispose_engine()
"""
            result = _run(script, path)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

            # An interrupted edit inside a SQLite transaction is recoverable after close/reopen.
            connection = sqlite3.connect(path)
            original = _schema_objects(connection)
            connection.execute("BEGIN IMMEDIATE")
            connection.execute("PRAGMA writable_schema=ON")
            sql = connection.execute("SELECT sql FROM sqlite_schema WHERE name='security_events'").fetchone()[0]
            connection.execute("UPDATE sqlite_schema SET sql=? WHERE name='security_events'", (sql.replace("created_at TEXT DEFAULT CURRENT_TIMESTAMP", f"created_at TEXT DEFAULT {NEW_DEFAULT}"),))
            next_version = connection.execute("PRAGMA schema_version").fetchone()[0] + 1
            connection.execute(f"PRAGMA schema_version={next_version}")
            connection.execute("PRAGMA writable_schema=OFF")
            connection.rollback()
            connection.close()
            reopened = sqlite3.connect(path)
            self.assertEqual(_schema_objects(reopened), original)
            self.assertEqual(reopened.execute("PRAGMA integrity_check").fetchone()[0], "ok")
            self.assertEqual(reopened.execute("PRAGMA foreign_key_check").fetchall(), [])
            reopened.close()


if __name__ == "__main__":
    unittest.main()
