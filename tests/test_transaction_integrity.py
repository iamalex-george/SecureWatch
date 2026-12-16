"""Transaction boundary, integrity, and synchronized alert-race tests."""

import json
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor

from sqlalchemy import insert, select, func, text
from sqlalchemy.exc import SQLAlchemyError

from tests.regression_support import (
    assert_isolated_database,
    initialize_isolated_schema,
    safe_connection,
)
from database.models import (
    alert_evidence,
    alerts,
    incident_alerts,
    incidents,
    log_imports,
    security_events,
)
import modules.detection_engine as detection_module
from modules.detection_engine import DetectionEngine
from modules.log_processor import LogProcessor


class TransactionIntegrityTests(unittest.TestCase):
    def setUp(self):
        assert_isolated_database()
        initialize_isolated_schema()

    def _insert_event(self, event_type="synthetic"):
        connection = safe_connection()
        try:
            with connection.begin():
                return connection.execute(insert(security_events).values(
                    source="fixture", event_timestamp="2025-01-01T00:00:00Z",
                    event_type=event_type,
                ).returning(security_events.c.id)).scalar_one()
        finally:
            connection.close()

    def _table_counts(self):
        connection = safe_connection()
        try:
            return {
                table.name: connection.execute(select(func.count()).select_from(table)).scalar_one()
                for table in (security_events, alerts, alert_evidence, log_imports)
            }
        finally:
            connection.close()

    def test_import_event_failure_rolls_back_import_claim(self):
        connection = safe_connection()
        try:
            connection.exec_driver_sql("""
                CREATE TRIGGER reject_test_event BEFORE INSERT ON security_events
                BEGIN SELECT RAISE(ABORT, 'injected event insert failure'); END
            """)
        finally:
            connection.close()

        content = json.dumps({"timestamp": "2025-01-01T00:00:00Z"}).encode()
        with self.assertRaises(SQLAlchemyError):
            LogProcessor().process_content(content, "rollback.jsonl")
        self.assertEqual(self._table_counts(), {
            "security_events": 0, "alerts": 0,
            "alert_evidence": 0, "log_imports": 0,
        })

    def test_alert_and_evidence_share_one_transaction(self):
        trigger_id = self._insert_event()
        # The invalid second event reference fails after the alert and first
        # evidence insert, exercising rollback at generate_alert's boundary.
        with self.assertRaises(SQLAlchemyError):
            DetectionEngine().generate_alert(
                trigger_id, "rollback_rule", "Rollback", "Test", "Low",
                [trigger_id, -987654],
            )

        self.assertEqual(self._table_counts()["alerts"], 0)
        self.assertEqual(self._table_counts()["alert_evidence"], 0)

    def test_detection_run_rolls_back_new_changes_and_preserves_preexisting_records(self):
        existing_event_id = self._insert_event("other")
        connection = safe_connection()
        try:
            with connection.begin():
                existing_incident_id = connection.execute(
                    insert(incidents).values(
                        title="Existing incident", severity="Low",
                    ).returning(incidents.c.id)
                ).scalar_one()
                existing_alert_id = connection.execute(
                    insert(alerts).values(
                        event_id=existing_event_id,
                        rule_name="preexisting_rule",
                        title="Existing alert",
                        severity="Low",
                    ).returning(alerts.c.id)
                ).scalar_one()
                connection.execute(insert(alert_evidence).values(
                    alert_id=existing_alert_id,
                    event_id=existing_event_id,
                    evidence_role="trigger",
                ))
                connection.execute(insert(incident_alerts).values(
                    incident_id=existing_incident_id,
                    alert_id=existing_alert_id,
                ))
        finally:
            connection.close()

        before = self._persisted_alert_state()
        self._insert_event("privilege_change")
        self._insert_event("service_started")
        connection = safe_connection()
        try:
            with connection.begin():
                connection.execute(text("""
                    UPDATE security_events SET severity='Medium', description='fixture'
                    WHERE event_type IN ('privilege_change', 'service_started')
                """))
        finally:
            connection.close()
        original = DetectionEngine._generate_alert
        calls = {"count": 0}

        def fail_on_second(self, connection, *args, **kwargs):
            calls["count"] += 1
            if calls["count"] == 2:
                raise RuntimeError("injected second alert failure")
            return original(self, connection, *args, **kwargs)

        DetectionEngine._generate_alert = fail_on_second
        try:
            with self.assertRaisesRegex(RuntimeError, "second alert"):
                DetectionEngine().run_all_detections()
        finally:
            DetectionEngine._generate_alert = original

        self.assertEqual(self._table_counts()["alerts"], 1)
        self.assertEqual(self._table_counts()["alert_evidence"], 1)
        self.assertEqual(self._persisted_alert_state(), before)

    def _persisted_alert_state(self):
        connection = safe_connection()
        try:
            return (
                [tuple(row) for row in connection.execute(select(alerts).order_by(alerts.c.id)).all()],
                [tuple(row) for row in connection.execute(select(alert_evidence).order_by(
                    alert_evidence.c.alert_id, alert_evidence.c.event_id
                )).all()],
                [tuple(row) for row in connection.execute(select(incident_alerts).order_by(
                    incident_alerts.c.incident_id, incident_alerts.c.alert_id
                )).all()],
            )
        finally:
            connection.close()

    def test_foreign_keys_and_integrity_after_workflow_operations(self):
        event_id = self._insert_event()
        with self.assertRaises(SQLAlchemyError):
            connection = safe_connection()
            try:
                with connection.begin():
                    connection.execute(insert(alerts).values(
                        event_id=event_id, rule_name="fk", title="bad",
                        severity="Low",
                    ))
                    connection.execute(insert(alert_evidence).values(
                        alert_id=999999, event_id=event_id,
                        evidence_role="trigger",
                    ))
            finally:
                connection.close()
        connection = safe_connection()
        try:
            self.assertEqual(connection.exec_driver_sql("PRAGMA integrity_check").scalar_one(), "ok")
            self.assertEqual(connection.exec_driver_sql("PRAGMA foreign_key_check").all(), [])
            self.assertEqual(connection.execute(select(func.count()).select_from(alerts)).scalar_one(), 0)
        finally:
            connection.close()


class AlertCreationConcurrencyTests(unittest.TestCase):
    """Force two workers to observe the same absent alert before either inserts."""

    def setUp(self):
        assert_isolated_database()
        initialize_isolated_schema()
        connection = safe_connection()
        try:
            with connection.begin():
                self.event_id = connection.execute(insert(security_events).values(
                    source="fixture", event_timestamp="2025-01-01T00:00:00Z",
                    event_type="synthetic",
                ).returning(security_events.c.id)).scalar_one()
        finally:
            connection.close()

    def test_concurrent_duplicate_alert_creation_observes_current_race(self):
        barrier = threading.Barrier(2)
        original_get_connection = detection_module.get_connection
        outcomes = []
        outcome_lock = threading.Lock()

        class SynchronizedConnection:
            def __init__(self, wrapped):
                self._wrapped = wrapped
                self.dialect = wrapped.dialect

            def execute(self, statement, *args, **kwargs):
                statement_text = str(statement)
                if "INSERT INTO alerts" in statement_text and "ON CONFLICT" in statement_text:
                    barrier.wait(timeout=10)
                return self._wrapped.execute(statement, *args, **kwargs)

            def begin(self):
                return self._wrapped.begin()

            def close(self):
                return self._wrapped.close()

        def synchronized_get_connection():
            return SynchronizedConnection(original_get_connection())

        detection_module.get_connection = synchronized_get_connection

        def create():
            try:
                alert_id = DetectionEngine().generate_alert(
                    self.event_id, "race_rule", "Race", "Concurrent test", "Low"
                )
                result = ("created", alert_id)
            except Exception as error:  # capture backend-specific race outcome
                result = ("error", type(error).__name__)
            with outcome_lock:
                outcomes.append(result)

        try:
            with ThreadPoolExecutor(max_workers=2) as pool:
                futures = [pool.submit(create) for _ in range(2)]
                for future in futures:
                    future.result(timeout=15)
        finally:
            detection_module.get_connection = original_get_connection

        counts = self._count_race_rows()
        classification = (
            "duplicate alerts" if counts[0] == 2
            else "one shared alert ID" if counts[0] == 1
            else "no alert created"
        )
        print(f"Observed synchronized alert-creation race: {classification}; outcomes={outcomes}")
        self.assertEqual(counts[0], 1)
        self.assertEqual(counts[1], counts[0])
        self.assertEqual(len(outcomes), 2)
        self.assertEqual([result[0] for result in outcomes], ["created", "created"])
        self.assertEqual(outcomes[0][1], outcomes[1][1])

    def _count_race_rows(self):
        connection = safe_connection()
        try:
            return (
                connection.execute(select(func.count()).select_from(alerts)).scalar_one(),
                connection.execute(select(func.count()).select_from(alert_evidence)).scalar_one(),
            )
        finally:
            connection.close()


class DetectionSnapshotConcurrencyTests(unittest.TestCase):
    def setUp(self):
        assert_isolated_database()
        initialize_isolated_schema()
        connection = safe_connection()
        try:
            with connection.begin():
                connection.execute(insert(security_events), [
                    {
                        "source": "fixture",
                        "event_timestamp": "2025-01-01T00:00:00Z",
                        "event_type": "login_failed",
                        "username": "existing-user",
                        "hostname": "lab",
                    },
                    {
                        "source": "fixture",
                        "event_timestamp": "2025-01-01T00:01:00Z",
                        "event_type": "login_failed",
                        "username": "existing-user",
                        "hostname": "lab",
                    },
                ])
        finally:
            connection.close()

    def test_import_during_candidate_reads_is_deferred_to_next_snapshot(self):
        read_snapshot_ready = threading.Event()
        allow_candidate_reads = threading.Event()
        import_started = threading.Event()
        import_finished = threading.Event()
        original_detector = DetectionEngine.detect_repeated_failed_logins

        def pause_after_first_rule_read(engine, connection=None):
            result = original_detector(engine, connection)
            read_snapshot_ready.set()
            if not allow_candidate_reads.wait(timeout=10):
                raise TimeoutError("test did not release candidate snapshot")
            return result

        DetectionEngine.detect_repeated_failed_logins = pause_after_first_rule_read
        pool = ThreadPoolExecutor(max_workers=2)
        detection_future = pool.submit(DetectionEngine().run_all_detections)

        def import_events():
            import_started.set()
            try:
                content = "".join(
                    json.dumps({
                        "timestamp": f"2025-01-01T00:0{minute}:00Z",
                        "event_type": "login_failed",
                        "username": "imported-user",
                        "hostname": "lab",
                    }) + "\n"
                    for minute in (2, 3, 4)
                ).encode()
                return LogProcessor().process_content(content, "concurrent.jsonl")
            finally:
                import_finished.set()

        try:
            self.assertTrue(read_snapshot_ready.wait(timeout=10))
            import_future = pool.submit(import_events)
            self.assertTrue(import_started.wait(timeout=10))
            # SQLite's read snapshot is active. In rollback-journal mode an
            # importer may write but cannot finish its commit until the read
            # transaction closes.
            self.assertFalse(import_finished.wait(timeout=0.1))
            allow_candidate_reads.set()
            first_run = detection_future.result(timeout=15)
            imported = import_future.result(timeout=15)
        finally:
            allow_candidate_reads.set()
            DetectionEngine.detect_repeated_failed_logins = original_detector
            pool.shutdown(wait=True)

        self.assertEqual(imported["saved"], 3)
        self.assertEqual(first_run["results_by_rule"]["repeated_failed_login_detection"], 0)
        self.assertEqual(first_run["total_detections"], 0)

        next_run = DetectionEngine().run_all_detections()
        self.assertEqual(next_run["results_by_rule"]["repeated_failed_login_detection"], 1)
        self.assertEqual(next_run["total_detections"], 1)
        self.assertEqual(next_run["new_alerts_generated"], 1)


if __name__ == "__main__":
    unittest.main()
