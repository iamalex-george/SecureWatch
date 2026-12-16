"""Import and detection regression coverage on an isolated SQLite database."""

import json
import unittest

from sqlalchemy import insert, select, func

from tests.regression_support import (
    assert_isolated_database,
    initialize_isolated_schema,
    safe_connection,
)
from database.models import (
    alert_evidence,
    alerts,
    log_imports,
    security_events,
)
from modules.detection_engine import DetectionEngine
from modules.log_processor import LogProcessor


class ImportRegressionTests(unittest.TestCase):
    def setUp(self):
        assert_isolated_database()
        initialize_isolated_schema()

    def _counts(self):
        connection = safe_connection()
        try:
            return (
                connection.execute(select(func.count()).select_from(security_events)).scalar_one(),
                connection.execute(select(func.count()).select_from(log_imports)).scalar_one(),
            )
        finally:
            connection.close()

    def test_duplicate_and_partial_import_history_are_consistent(self):
        processor = LogProcessor()
        content = (
            json.dumps({"timestamp": "2025-01-01T00:00:00Z", "event_type": "login_failed"})
            + "\n"
            + "{broken json}\n"
            + json.dumps({"timestamp": "2025-01-01T00:01:00Z", "event_type": "login_failed"})
            + "\n"
        ).encode()
        first = processor.process_content(content, "partial.jsonl")
        self.assertEqual((first["status"], first["processed"], first["failed"], first["saved"]),
                         ("partial", 2, 1, 2))
        self.assertEqual(self._counts(), (2, 1))

        duplicate = processor.process_content(content, "renamed.jsonl")
        self.assertTrue(duplicate["already_imported"])
        self.assertEqual(duplicate["status"], "duplicate")
        self.assertEqual(duplicate["import_id"], first["import_id"])
        self.assertEqual(self._counts(), (2, 1))

        connection = safe_connection()
        try:
            history = connection.execute(select(log_imports)).mappings().one()
            self.assertEqual((history["processed_events"], history["failed_events"],
                              history["saved_events"], history["status"]),
                             (2, 1, 2, "partial"))
        finally:
            connection.close()

        failed = processor.process_content(b"not-json\n", "failed.jsonl")
        self.assertEqual((failed["status"], failed["failed"], failed["saved"]),
                         ("failed", 1, 0))
        self.assertEqual(self._counts(), (2, 2))

    def test_upload_parser_rejects_size_encoding_and_non_jsonl(self):
        processor = LogProcessor()
        with self.assertRaisesRegex(ValueError, "Only .jsonl"):
            processor.process_content(b"{}", "events.txt")
        with self.assertRaisesRegex(ValueError, "valid UTF-8"):
            processor.process_content(b"\xff", "events.jsonl")
        with self.assertRaisesRegex(ValueError, "maximum allowed size"):
            processor.process_content(b"x" * (processor.MAX_FILE_SIZE + 1), "events.jsonl")
        self.assertEqual(self._counts(), (0, 0))


class DetectionRegressionTests(unittest.TestCase):
    def setUp(self):
        assert_isolated_database()
        initialize_isolated_schema()

    def _event(self, when, kind="login_failed", user="analyst", host="lab"):
        connection = safe_connection()
        try:
            with connection.begin():
                return connection.execute(insert(security_events).values(
                    source="synthetic", event_timestamp=when, event_type=kind,
                    username=user, hostname=host,
                ).returning(security_events.c.id)).scalar_one()
        finally:
            connection.close()

    def test_failed_login_threshold_window_and_supporting_evidence(self):
        ids = [
            self._event("2025-01-01T00:00:00Z"),
            self._event("2025-01-01T00:02:00Z"),
            self._event("2025-01-01T00:05:00Z"),
        ]
        engine = DetectionEngine()
        detections = engine.detect_repeated_failed_logins()
        self.assertEqual(len(detections), 1)
        self.assertEqual(detections[0]["event_id"], ids[-1])
        self.assertEqual(detections[0]["evidence_event_ids"], ids)

        first_run = engine.run_all_detections()
        self.assertEqual(first_run["new_alerts_generated"], 1)
        second_run = DetectionEngine().run_all_detections()
        self.assertEqual(second_run["new_alerts_generated"], 0)

        connection = safe_connection()
        try:
            self.assertEqual(connection.execute(select(func.count()).select_from(alerts)).scalar_one(), 1)
            links = connection.execute(select(alert_evidence)).mappings().all()
            self.assertEqual(len(links), 3)
            self.assertEqual({row["event_id"] for row in links}, set(ids))
            self.assertEqual(sum(row["evidence_role"] == "trigger" for row in links), 1)
        finally:
            connection.close()

    def test_existing_alert_is_reused_without_changing_detection_counts(self):
        ids = [
            self._event("2025-01-01T00:00:00Z"),
            self._event("2025-01-01T00:01:00Z"),
            self._event("2025-01-01T00:02:00Z"),
        ]
        detection = DetectionEngine().detect_repeated_failed_logins()[0]
        existing_alert_id = DetectionEngine().generate_alert(
            event_id=detection["event_id"],
            rule_name="repeated_failed_login_detection",
            title="Existing detection",
            description="Preexisting alert",
            severity="Medium",
            evidence_event_ids=detection["evidence_event_ids"],
        )

        result = DetectionEngine().run_all_detections()
        self.assertEqual(result["results_by_rule"]["repeated_failed_login_detection"], 1)
        self.assertEqual(result["total_detections"], 1)
        self.assertEqual(result["new_alerts_generated"], 0)
        connection = safe_connection()
        try:
            self.assertEqual(connection.execute(
                select(func.count()).select_from(alerts)
            ).scalar_one(), 1)
            links = connection.execute(
                select(alert_evidence).where(alert_evidence.c.alert_id == existing_alert_id)
            ).mappings().all()
            self.assertEqual({row["event_id"] for row in links}, set(ids))
        finally:
            connection.close()

    def test_detection_rules_find_success_privilege_and_service_events(self):
        self._event("2025-01-01T00:00:00Z", "login_failed")
        self._event("2025-01-01T00:01:00Z", "login_failed")
        self._event("2025-01-01T00:02:00Z", "login_failed")
        successful = self._event("2025-01-01T00:03:00Z", "login_success")
        privilege = self._event("2025-01-01T00:04:00Z", "privilege_change")
        service = self._event("2025-01-01T00:05:00Z", "service_started")

        engine = DetectionEngine()
        success_hits = engine.detect_successful_login_after_failures()
        self.assertEqual(len(success_hits), 1)
        self.assertEqual(success_hits[0]["event_id"], successful)
        self.assertEqual(len(success_hits[0]["evidence_event_ids"]), 4)
        self.assertEqual([row["id"] for row in engine.detect_privilege_changes()], [privilege])
        self.assertEqual([row["id"] for row in engine.detect_unexpected_service_activity()], [service])

    def test_failed_login_threshold_and_outside_window_do_not_match(self):
        self._event("2025-01-01T00:00:00Z", user="below-threshold")
        self._event("2025-01-01T00:01:00Z", user="below-threshold")
        self._event("2025-01-01T00:00:00Z", user="outside-window")
        self._event("2025-01-01T00:02:30Z", user="outside-window")
        self._event("2025-01-01T00:05:00.000000001Z", user="outside-window")
        self.assertEqual(DetectionEngine().detect_repeated_failed_logins(), [])


if __name__ == "__main__":
    unittest.main()
