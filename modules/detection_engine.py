from decimal import Decimal

from sqlalchemy import text
from sqlalchemy.dialects.postgresql import insert as postgresql_insert
from sqlalchemy.dialects.sqlite import insert as sqlite_insert

from database.db import get_connection
from database.models import alerts
from modules.timestamps import (
    parse_timestamp,
    timestamp_order_key,
    utc_timestamp_text,
)


class DetectionEngine:
    """
    Analyses stored security events and identifies
    suspicious activity patterns.
    """

    FAILED_LOGIN_THRESHOLD = 3
    CORRELATION_WINDOW_MINUTES = 5

    def __init__(self):
        self.alerts_generated = 0

    @staticmethod
    def _parse_timestamp(value):
        """Return UTC seconds for an offset-aware timestamp only."""
        try:
            return parse_timestamp(value, require_timezone=True).seconds
        except ValueError:
            return None

    @staticmethod
    def _sort_detection_events(grouped_events):
        """Sort usable events by instant; naive legacy values remain unknown."""
        result = {}
        for key, events in grouped_events.items():
            aware_events = []
            for event in events:
                parsed_time = DetectionEngine._parse_timestamp(
                    event["event_timestamp"]
                )
                if parsed_time is not None:
                    event["_parsed_time"] = parsed_time
                    aware_events.append(event)
            result[key] = sorted(
                aware_events,
                key=lambda event: (event["_parsed_time"], event["id"]),
            )
        return result

    def detect_repeated_failed_logins(self, connection=None):
        """
        Detect three or more failed logins within five minutes
        for the same username and hostname.

        The first event that reaches the threshold becomes
        the trigger event.
        """

        owns_connection = connection is None
        connection = connection or get_connection()

        try:
            rows = connection.execute(text("""
                SELECT
                    id,
                    username,
                    hostname,
                    event_timestamp
                FROM security_events
                WHERE event_type = 'login_failed'
                ORDER BY id
            """)).mappings().all()

            grouped_events = {}

            for row in rows:
                event = dict(row)
                key = (event["username"], event["hostname"])

                grouped_events.setdefault(key, []).append(event)

            grouped_events = self._sort_detection_events(grouped_events)
            detections = []
            window = Decimal(self.CORRELATION_WINDOW_MINUTES * 60)

            for (username, hostname), events in grouped_events.items():
                active_window = []
                last_trigger_time = None

                for event in events:
                    event_time = event["_parsed_time"]

                    active_window = [
                        previous
                        for previous in active_window
                        if event_time - previous["_parsed_time"] <= window
                    ]

                    event["_parsed_time"] = event_time
                    active_window.append(event)

                    if len(active_window) < self.FAILED_LOGIN_THRESHOLD:
                        continue

                    if (
                        last_trigger_time is not None
                        and event_time - last_trigger_time <= window
                    ):
                        continue

                    evidence_ids = [
                        item["id"] for item in active_window
                    ]

                    detections.append({
                        "event_id": event["id"],
                        "username": username,
                        "hostname": hostname,
                        "failed_attempts": len(active_window),
                        "evidence_event_ids": evidence_ids,
                        "event_timestamp": event["event_timestamp"]
                    })

                    last_trigger_time = event_time

            return detections

        finally:
            if owns_connection:
                connection.close()

    def detect_successful_login_after_failures(self, connection=None):
        """
        Detect successful logins preceded by at least three
        failed attempts within the previous five minutes.

        All preceding failed attempts are retained as evidence.
        """

        owns_connection = connection is None
        connection = connection or get_connection()

        try:
            rows = connection.execute(text("""
                SELECT
                    id,
                    username,
                    hostname,
                    event_type,
                    event_timestamp
                FROM security_events
                WHERE event_type IN (
                    'login_failed',
                    'login_success'
                )
                ORDER BY id
            """)).mappings().all()

            grouped_events = {}

            for row in rows:
                event = dict(row)
                key = (event["username"], event["hostname"])

                grouped_events.setdefault(key, []).append(event)

            grouped_events = self._sort_detection_events(grouped_events)
            detections = []
            window = Decimal(self.CORRELATION_WINDOW_MINUTES * 60)

            for (username, hostname), events in grouped_events.items():
                failed_events = []

                for event in events:
                    event_time = event["_parsed_time"]
                    failed_events = [
                        failure
                        for failure in failed_events
                        if event_time - failure["timestamp"] <= window
                    ]

                    if event["event_type"] == "login_failed":
                        failed_events.append({
                            "id": event["id"],
                            "timestamp": event_time
                        })

                    elif event["event_type"] == "login_success":
                        preceding_failures = [
                            failure
                            for failure in failed_events
                            if Decimal(0) < event_time - failure["timestamp"]
                        ]

                        if len(preceding_failures) < self.FAILED_LOGIN_THRESHOLD:
                            continue

                        detections.append({
                            "event_id": event["id"],
                            "username": username,
                            "hostname": hostname,
                            "failed_attempts": len(preceding_failures),
                            "successful_login_time": event["event_timestamp"],
                            "evidence_event_ids": [
                                failure["id"]
                                for failure in preceding_failures
                            ] + [event["id"]]
                        })

            return detections

        finally:
            if owns_connection:
                connection.close()

    def detect_privilege_changes(self, connection=None):
        """
        Detect account privilege changes that may require
        security investigation.
        """

        owns_connection = connection is None
        connection = connection or get_connection()

        try:
            rows = connection.execute(text("""
                SELECT
                    id,
                    username,
                    hostname,
                    event_timestamp,
                    severity,
                    description
                FROM security_events
                WHERE event_type = 'privilege_change'
            """)).mappings().all()
            return sorted(
                (dict(row) for row in rows),
                key=lambda row: (
                    timestamp_order_key(row["event_timestamp"]), row["id"]
                ),
                reverse=True,
            )

        finally:
            if owns_connection:
                connection.close()

    def detect_unexpected_service_activity(self, connection=None):
        """
        Detect service-start events that may require
        security investigation.
        """

        owns_connection = connection is None
        connection = connection or get_connection()

        try:
            rows = connection.execute(text("""
                SELECT
                    id,
                    username,
                    hostname,
                    event_timestamp,
                    severity,
                    description
                FROM security_events
                WHERE event_type = 'service_started'
            """)).mappings().all()
            return sorted(
                (dict(row) for row in rows),
                key=lambda row: (
                    timestamp_order_key(row["event_timestamp"]), row["id"]
                ),
                reverse=True,
            )

        finally:
            if owns_connection:
                connection.close()

    def _generate_alert(
        self,
        connection,
        event_id,
        rule_name,
        title,
        description,
        severity,
        evidence_event_ids=None
    ):
        """Create/reuse an alert and add its evidence within caller transaction."""
        evidence_ids = list(evidence_event_ids or [])
        if event_id not in evidence_ids:
            evidence_ids.append(event_id)
        evidence_ids = list(dict.fromkeys(evidence_ids))

        dialect_name = connection.dialect.name
        if dialect_name == "sqlite":
            alert_insert = sqlite_insert(alerts)
        elif dialect_name == "postgresql":
            alert_insert = postgresql_insert(alerts)
        else:
            raise RuntimeError(
                "Alert creation requires SQLite or PostgreSQL; "
                f"got {dialect_name}."
            )

        insert_result = connection.execute(
            alert_insert.values(
                event_id=event_id,
                rule_name=rule_name,
                title=title,
                description=description,
                severity=severity,
                created_at=utc_timestamp_text(),
            )
            .on_conflict_do_nothing(
                index_elements=[alerts.c.event_id, alerts.c.rule_name]
            )
            .returning(alerts.c.id)
        )
        alert_id = insert_result.scalar_one_or_none()
        is_new_alert = alert_id is not None

        if not is_new_alert:
            alert_id = connection.execute(text("""
                SELECT id
                FROM alerts
                WHERE event_id = :event_id
                  AND rule_name = :rule_name
                ORDER BY id
                LIMIT 1
            """), {
                "event_id": event_id,
                "rule_name": rule_name,
            }).scalar_one_or_none()
            if alert_id is None:
                raise RuntimeError(
                    "Alert conflict occurred but the matching alert "
                    "could not be retrieved."
                )

        for evidence_id in evidence_ids:
            evidence_role = "trigger" if evidence_id == event_id else "supporting"
            connection.execute(text("""
                INSERT INTO alert_evidence (
                    alert_id, event_id, evidence_role, linked_at
                )
                VALUES (
                    :alert_id, :event_id, :evidence_role, :linked_at
                )
                ON CONFLICT (alert_id, event_id) DO NOTHING
            """), {
                "alert_id": alert_id,
                "event_id": evidence_id,
                "evidence_role": evidence_role,
                "linked_at": utc_timestamp_text(),
            })

        return alert_id, is_new_alert

    def generate_alert(
        self,
        event_id,
        rule_name,
        title,
        description,
        severity,
        evidence_event_ids=None
    ):
        """Create/reuse one alert in its own transaction."""
        connection = get_connection()
        try:
            try:
                with connection.begin():
                    alert_id, is_new_alert = self._generate_alert(
                        connection,
                        event_id,
                        rule_name,
                        title,
                        description,
                        severity,
                        evidence_event_ids,
                    )
            except Exception as error:
                print("Alert generation failed:", error)
                raise

            if is_new_alert:
                self.alerts_generated += 1
            return alert_id
        finally:
            connection.close()

    def run_all_detections(self):
        """
        Read one consistent candidate snapshot, then persist the complete
        alert/evidence result set in one write transaction. SQLite uses an
        explicit read transaction; PostgreSQL uses REPEATABLE READ. The read
        connection closes before the single persistence transaction starts,
        so imports committed after the candidate snapshot are handled by a
        subsequent detection run.
        """

        self.alerts_generated = 0

        candidate_connection = get_connection()
        try:
            if candidate_connection.dialect.name == "postgresql":
                candidate_connection = candidate_connection.execution_options(
                    isolation_level="REPEATABLE READ"
                )
            elif candidate_connection.dialect.name != "sqlite":
                raise RuntimeError(
                    "Detection requires SQLite or PostgreSQL; "
                    f"got {candidate_connection.dialect.name}."
                )

            with candidate_connection.begin():
                if candidate_connection.dialect.name == "sqlite":
                    # SQLAlchemy's SQLite driver may defer BEGIN for SELECTs.
                    # Start it explicitly so all four queries share one view.
                    candidate_connection.exec_driver_sql("BEGIN")
                else:
                    candidate_connection.exec_driver_sql(
                        "SET TRANSACTION READ ONLY"
                    )

                detection_groups = [
                    {
                        "rule_name": "repeated_failed_login_detection",
                        "title": "Repeated Failed Login Attempts",
                        "severity": "Medium",
                        "events": self.detect_repeated_failed_logins(
                            candidate_connection
                        ),
                    },
                    {
                        "rule_name": "successful_login_after_failures_detection",
                        "title": "Successful Login After Repeated Failures",
                        "severity": "Medium",
                        "events": self.detect_successful_login_after_failures(
                            candidate_connection
                        ),
                    },
                    {
                        "rule_name": "privilege_change_detection",
                        "title": "Unexpected Privilege Change",
                        "events": self.detect_privilege_changes(
                            candidate_connection
                        ),
                    },
                    {
                        "rule_name": "unexpected_service_activity_detection",
                        "title": "Unexpected Service Activity",
                        "events": self.detect_unexpected_service_activity(
                            candidate_connection
                        ),
                    },
                ]
        finally:
            candidate_connection.close()

        results_by_rule = {}
        total_detections = 0
        new_alerts_generated = 0
        persistence_connection = get_connection()

        try:
            with persistence_connection.begin():
                for group in detection_groups:
                    events = group["events"]
                    rule_name = group["rule_name"]

                    results_by_rule[rule_name] = len(events)
                    total_detections += len(events)

                    for event in events:
                        if rule_name in (
                            "privilege_change_detection",
                            "unexpected_service_activity_detection"
                        ):
                            event_id = event["id"]
                            severity = event["severity"]
                            description = event["description"]
                            evidence_ids = [event_id]
                        else:
                            event_id = event["event_id"]
                            severity = group["severity"]
                            evidence_ids = event["evidence_event_ids"]

                            if rule_name == "repeated_failed_login_detection":
                                description = (
                                    f"Detected {event['failed_attempts']} failed "
                                    f"login attempts within "
                                    f"{self.CORRELATION_WINDOW_MINUTES} minutes "
                                    f"for account {event['username']} on host "
                                    f"{event['hostname']}."
                                )
                            else:
                                description = (
                                    f"Detected a successful login following "
                                    f"{event['failed_attempts']} failed login "
                                    f"attempts within "
                                    f"{self.CORRELATION_WINDOW_MINUTES} minutes "
                                    f"for account {event['username']} on host "
                                    f"{event['hostname']}."
                                )

                        try:
                            _, is_new_alert = self._generate_alert(
                                persistence_connection,
                                event_id=event_id,
                                rule_name=rule_name,
                                title=group["title"],
                                description=description,
                                severity=severity,
                                evidence_event_ids=evidence_ids,
                            )
                        except Exception as error:
                            print("Alert generation failed:", error)
                            raise
                        new_alerts_generated += int(is_new_alert)
        except Exception:
            self.alerts_generated = 0
            raise
        finally:
            persistence_connection.close()

        self.alerts_generated = new_alerts_generated

        return {
            "rules_executed": len(detection_groups),
            "total_detections": total_detections,
            "new_alerts_generated": self.alerts_generated,
            "results_by_rule": results_by_rule
        }
