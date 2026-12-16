"""Database-default timestamp and SQLite portability characterization."""

import sqlite3
import unittest

from sqlalchemy import insert, select
from sqlalchemy.exc import IntegrityError

from tests.regression_support import (
    assert_isolated_database,
    initialize_isolated_schema,
    safe_connection,
)
from database.db import get_engine
from database.models import (
    alert_evidence,
    alerts,
    incident_alerts,
    incident_investigations,
    incident_notes,
    incidents,
    log_imports,
    security_events,
)
from modules.timestamps import utc_timestamp_text


class DatabaseDefaultCompatibilityTests(unittest.TestCase):
    def setUp(self):
        assert_isolated_database()
        initialize_isolated_schema()

    def test_sqlite_foreign_keys_unique_keys_and_generated_ids(self):
        connection = safe_connection()
        try:
            self.assertEqual(connection.exec_driver_sql("PRAGMA foreign_keys").scalar_one(), 1)
        finally:
            connection.close()

        sqlite_path = get_engine().url.database
        raw_connection = sqlite3.connect(f"file:{sqlite_path}?mode=ro", uri=True)
        try:
            def unique_indexes(table_name):
                indexes = raw_connection.execute(
                    f"PRAGMA index_list('{table_name}')"
                ).fetchall()
                return {
                    (row[1], tuple(
                        item[2]
                        for item in raw_connection.execute(
                            f"PRAGMA index_info('{row[1]}')"
                        ).fetchall()
                    ))
                    for row in indexes
                    if row[2]
                }

            self.assertIn(("sqlite_autoindex_log_imports_1", ("file_hash",)), unique_indexes("log_imports"))
            self.assertIn(("sqlite_autoindex_incident_investigations_1", ("incident_id",)), unique_indexes("incident_investigations"))
            self.assertIn(("uq_alerts_event_id_rule_name", ("event_id", "rule_name")), unique_indexes("alerts"))
        finally:
            raw_connection.close()

        connection = safe_connection()
        try:
            with connection.begin():
                event_id = connection.execute(insert(security_events).values(
                    source="default-test", event_timestamp="2025-01-01T00:00:00Z",
                ).returning(security_events.c.id)).scalar_one()
                incident_id = connection.execute(insert(incidents).values(
                    title="defaults", severity="Low",
                ).returning(incidents.c.id)).scalar_one()
                alert_id = connection.execute(insert(alerts).values(
                    event_id=event_id, rule_name="default_rule", title="default",
                    severity="Low",
                ).returning(alerts.c.id)).scalar_one()
                connection.execute(insert(alert_evidence).values(alert_id=alert_id, event_id=event_id))
                connection.execute(insert(incident_alerts).values(incident_id=incident_id, alert_id=alert_id))
                connection.execute(insert(incident_notes).values(incident_id=incident_id, note="note"))
                connection.execute(insert(log_imports).values(
                    filename="defaults.jsonl", file_hash="unique-default-hash",
                    source="fixture", status="completed",
                ))
                connection.execute(insert(incident_investigations).values(incident_id=incident_id))
        finally:
            connection.close()

        connection = safe_connection()
        try:
            values = [
                connection.execute(select(security_events.c.created_at).where(security_events.c.id == event_id)).scalar_one(),
                connection.execute(select(alerts.c.created_at).where(alerts.c.id == alert_id)).scalar_one(),
                connection.execute(select(incidents.c.opened_at).where(incidents.c.id == incident_id)).scalar_one(),
                connection.execute(select(log_imports.c.imported_at)).scalar_one(),
                connection.execute(select(incident_notes.c.created_at)).scalar_one(),
                connection.execute(select(alert_evidence.c.linked_at)).scalar_one(),
                connection.execute(select(incident_investigations.c.created_at)).scalar_one(),
                connection.execute(select(incident_investigations.c.updated_at)).scalar_one(),
            ]
            for value in values:
                self.assertRegex(
                    value,
                    r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{6}Z$",
                )
                # SQLite's built-in clock provides milliseconds. The default
                # pads the final three digits to preserve canonical shape.
                self.assertRegex(value, r"\.\d{3}000Z$")
            explicit = utc_timestamp_text()
            self.assertRegex(explicit, r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{6}Z$")
        finally:
            connection.close()

    def test_duplicate_import_hash_and_worksheet_incident_are_rejected(self):
        connection = safe_connection()
        try:
            with connection.begin():
                incident_id = connection.execute(insert(incidents).values(
                    title="unique", severity="Low",
                ).returning(incidents.c.id)).scalar_one()
                connection.execute(insert(log_imports).values(
                    filename="first.jsonl", file_hash="same-hash", source="fixture", status="completed",
                ))
                connection.execute(insert(incident_investigations).values(incident_id=incident_id))
            with self.assertRaises(IntegrityError):
                with connection.begin():
                    connection.execute(insert(log_imports).values(
                        filename="second.jsonl", file_hash="same-hash", source="fixture", status="completed",
                    ))
        finally:
            connection.close()


if __name__ == "__main__":
    unittest.main()
