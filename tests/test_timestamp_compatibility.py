"""Timestamp policy and isolated SQLite workflow tests."""

import json
import atexit
import os
import tempfile
import unittest
from pathlib import Path


_TEST_DIRECTORY = tempfile.TemporaryDirectory(prefix="securewatch-timestamps-")
atexit.register(_TEST_DIRECTORY.cleanup)
os.environ.pop("DATABASE_URL", None)
os.environ["SECUREWATCH_SQLITE_PATH"] = str(
    Path(_TEST_DIRECTORY.name) / "isolated" / "timestamps.db"
)
os.environ.setdefault("SECUREWATCH_SECRET_KEY", "timestamp-test-secret")

from sqlalchemy import insert, select, text  # noqa: E402

from database.db import dispose_engine, get_connection, get_engine  # noqa: E402
from database.models import (  # noqa: E402
    alert_evidence,
    alerts,
    incident_notes,
    incidents,
    log_imports,
    metadata,
    security_events,
)
from modules.detection_engine import DetectionEngine  # noqa: E402
from modules.incident_assessment import IncidentAssessment  # noqa: E402
from modules.incident_investigation import IncidentInvestigation  # noqa: E402
from modules.incident_manager import IncidentManager  # noqa: E402
from modules.log_processor import LogProcessor  # noqa: E402
from modules.timestamps import (  # noqa: E402
    parse_timestamp,
    timestamp_order_key,
    utc_timestamp_text,
)


class TimestampPolicyTests(unittest.TestCase):
    def test_offset_normalization_and_arbitrary_fraction_order(self):
        self.assertEqual(
            parse_timestamp("2025-01-01T00:00:00+02:00").seconds,
            parse_timestamp("2024-12-31T22:00:00Z").seconds,
        )
        self.assertLess(
            timestamp_order_key("2025-01-01T00:00:00.123456789Z"),
            timestamp_order_key("2025-01-01T00:00:00.123456790Z"),
        )
        self.assertLess(
            timestamp_order_key("2024-12-31T17:00:00-05:00"),
            timestamp_order_key("2025-01-01T00:00:01Z"),
        )

    def test_invalid_and_naive_classification(self):
        with self.assertRaisesRegex(ValueError, "valid ISO 8601"):
            parse_timestamp("not-a-time")
        with self.assertRaisesRegex(ValueError, "Timezone-naive"):
            parse_timestamp("2025-01-01T00:00:00", require_timezone=True)
        self.assertLess(
            timestamp_order_key("2025-01-01T00:00:00"),
            timestamp_order_key("2020-01-01T00:00:00Z"),
        )

    def test_generated_timestamp_is_fixed_utc_text(self):
        value = utc_timestamp_text()
        self.assertRegex(value, r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{6}Z$")
        self.assertTrue(parse_timestamp(value, require_timezone=True).aware)


class IsolatedSQLiteWorkflowTests(unittest.TestCase):
    def setUp(self):
        metadata.drop_all(get_engine())
        metadata.create_all(get_engine())

    def _insert_event(self, timestamp, event_type="other", user="analyst", host="lab"):
        connection = get_connection()
        try:
            with connection.begin():
                return connection.execute(
                    insert(security_events).values(
                        source="synthetic",
                        event_timestamp=timestamp,
                        event_type=event_type,
                        username=user,
                        hostname=host,
                    ).returning(security_events.c.id)
                ).scalar_one()
        finally:
            connection.close()

    def test_ingestion_rejects_naive_and_preserves_aware_text(self):
        processor = LogProcessor()
        with self.assertRaisesRegex(ValueError, "Timezone-naive"):
            processor.normalize_event({"timestamp": "2025-01-01T00:00:00"})
        with self.assertRaisesRegex(ValueError, "valid ISO 8601"):
            processor.normalize_event({"timestamp": "not-a-timestampZ"})

        original = " 2025-01-01T00:00:00.123456789+02:00 "
        result = processor.process_content(
            (json.dumps({"timestamp": original}) + "\n").encode(),
            "offset.jsonl",
        )
        self.assertEqual(result["saved"], 1)

        connection = get_connection()
        try:
            stored = connection.execute(
                select(security_events.c.event_timestamp, security_events.c.created_at)
            ).mappings().one()
            imported = connection.execute(
                select(log_imports.c.imported_at)
            ).scalar_one()
        finally:
            connection.close()

        self.assertEqual(stored["event_timestamp"], original)
        self.assertRegex(stored["created_at"], r"\.\d{6}Z$")
        self.assertRegex(imported, r"\.\d{6}Z$")

    def test_dashboard_recent_events_uses_timestamp_order_in_batches(self):
        self._insert_event("2025-01-01T00:03:00Z")
        self._insert_event("2025-01-01T02:00:00+02:00")
        self._insert_event("2024-01-01T00:00:00")

        from app import _recent_events_by_timestamp

        connection = get_connection()
        try:
            rows = _recent_events_by_timestamp(
                connection, limit=2, batch_size=1
            )
        finally:
            connection.close()

        self.assertEqual(
            [row["event_timestamp"] for row in rows],
            ["2025-01-01T00:03:00Z", "2025-01-01T02:00:00+02:00"],
        )

    def test_historical_naive_values_are_preserved_and_not_detected(self):
        original = "2022-04-03 02:01:00.123456789"
        event_id = self._insert_event(original, "login_failed")

        detection_results = DetectionEngine().detect_repeated_failed_logins()
        self.assertEqual(detection_results, [])

        connection = get_connection()
        try:
            stored = connection.execute(
                select(security_events.c.event_timestamp).where(
                    security_events.c.id == event_id
                )
            ).scalar_one()
        finally:
            connection.close()
        self.assertEqual(stored, original)

    def test_detection_orders_offsets_and_preserves_full_fraction(self):
        # Insert out of chronological order; the timestamps all represent a
        # three-minute UTC interval despite differing offsets and precision.
        newest_id = self._insert_event(
            "2025-01-01T00:03:00.000000000Z", "login_failed"
        )
        oldest_id = self._insert_event(
            "2025-01-01T02:00:00+02:00", "login_failed"
        )
        middle_id = self._insert_event(
            "2024-12-31T19:02:00.000000000-05:00", "login_failed"
        )

        results = DetectionEngine().detect_repeated_failed_logins()
        self.assertEqual(len(results), 1)
        self.assertEqual(results[0]["event_id"], newest_id)
        self.assertEqual(
            results[0]["evidence_event_ids"],
            [oldest_id, middle_id, newest_id],
        )

        DetectionEngine().generate_alert(
            event_id=newest_id,
            rule_name="synthetic_timestamp_rule",
            title="Synthetic timestamp alert",
            description="Synthetic evidence",
            severity="Low",
            evidence_event_ids=results[0]["evidence_event_ids"],
        )
        connection = get_connection()
        try:
            generated = connection.execute(text("""
                SELECT a.created_at AS alert_created, ae.linked_at
                FROM alerts a
                JOIN alert_evidence ae ON ae.alert_id = a.id
                WHERE a.rule_name = 'synthetic_timestamp_rule'
            """)).mappings().all()
        finally:
            connection.close()
        self.assertEqual(len(generated), 3)
        for row in generated:
            self.assertRegex(row["alert_created"], r"\.\d{6}Z$")
            self.assertRegex(row["linked_at"], r"\.\d{6}Z$")

    def test_timeline_assessment_notes_and_generated_workflow_times(self):
        manager = IncidentManager()
        incident_id = manager.create_incident("Synthetic incident", "Low", "Test")
        event_naive = self._insert_event("2024-01-01T00:00:00", "other")
        event_aware = self._insert_event("2020-01-01T00:00:00Z", "other")

        connection = get_connection()
        try:
            with connection.begin():
                alert_id = connection.execute(
                    insert(alerts).values(
                        event_id=event_aware,
                        rule_name="custom_test_rule",
                        title="Synthetic alert",
                        severity="Low",
                        created_at=utc_timestamp_text(),
                    ).returning(alerts.c.id)
                ).scalar_one()
                connection.execute(
                    insert(alert_evidence),
                    [
                        {
                            "alert_id": alert_id,
                            "event_id": event_naive,
                            "linked_at": utc_timestamp_text(),
                        },
                        {
                            "alert_id": alert_id,
                            "event_id": event_aware,
                            "linked_at": utc_timestamp_text(),
                        },
                    ],
                )
        finally:
            connection.close()

        self.assertTrue(manager.link_alert_to_incident(incident_id, alert_id))
        manager.add_investigation_note(incident_id, "Test", "Synthetic note")

        connection = get_connection()
        try:
            with connection.begin():
                connection.execute(
                    insert(incident_notes),
                    [
                        {
                            "incident_id": incident_id,
                            "note_type": "Historical naive",
                            "note": "naive note",
                            "created_at": "2022-01-01T00:00:00",
                        },
                        {
                            "incident_id": incident_id,
                            "note_type": "Historical aware",
                            "note": "aware note",
                            "created_at": "2021-01-01T00:00:00Z",
                        },
                    ],
                )
        finally:
            connection.close()

        timeline = manager.get_incident_timeline(incident_id)
        event_entries = [item for item in timeline if item["entry_type"] == "Security Event"]
        self.assertEqual(len(event_entries), 2)
        self.assertEqual(
            [item["timeline_timestamp"] for item in event_entries],
            ["2024-01-01T00:00:00", "2020-01-01T00:00:00Z"],
        )

        assessment = IncidentAssessment()
        context = assessment.get_incident_context(incident_id)
        self.assertEqual([note["note"] for note in context["notes"][:2]], [
            "naive note", "aware note"
        ])
        report = assessment.generate_assessment_report(incident_id)
        self.assertEqual(report["evidence_inventory"]["unique_event_count"], 2)
        self.assertEqual(
            report["evidence_inventory"]["first_event_timestamp"],
            "2024-01-01T00:00:00",
        )

        workflow = IncidentInvestigation()
        draft = {
            "analyst_name": "Analyst",
            "investigation_summary": "Summary",
            "suspicious_indicators": "Indicators",
            "potential_impact": "Impact",
            "recommended_actions": "Actions",
            "additional_observations": "Observations",
        }
        workflow.save_draft(incident_id, draft)
        workflow.submit_for_review(incident_id, draft)
        workflow.mark_reviewed(incident_id, "Reviewer", "Reviewed")
        manager.update_incident_status(incident_id, "Closed")

        connection = get_connection()
        try:
            generated = connection.execute(text("""
                SELECT i.opened_at, i.closed_at, n.created_at,
                       w.created_at AS worksheet_created,
                       w.submitted_at, w.reviewed_at, w.updated_at,
                       ia.linked_at, a.created_at AS alert_created,
                       ae.linked_at AS evidence_linked
                FROM incidents i
                JOIN incident_notes n ON n.incident_id = i.id
                JOIN incident_investigations w ON w.incident_id = i.id
                JOIN incident_alerts ia ON ia.incident_id = i.id
                JOIN alerts a ON a.id = ia.alert_id
                JOIN alert_evidence ae ON ae.alert_id = a.id
                WHERE i.id = :incident_id AND n.note_type = 'Test'
                ORDER BY ae.event_id
                LIMIT 1
            """), {"incident_id": incident_id}).mappings().one()
        finally:
            connection.close()

        for value in generated.values():
            self.assertRegex(value, r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{6}Z$")

        connection = get_connection()
        try:
            self.assertEqual(
                connection.execute(text("PRAGMA integrity_check")).scalar_one(),
                "ok",
            )
            self.assertEqual(
                connection.execute(text("PRAGMA foreign_key_check")).all(),
                [],
            )
        finally:
            connection.close()


if __name__ == "__main__":
    unittest.main()
