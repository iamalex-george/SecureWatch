from datetime import datetime, timedelta

from database.db import get_connection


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
        """Convert an ISO timestamp into a datetime object."""
        try:
            return datetime.fromisoformat(value)
        except (TypeError, ValueError):
            return None

    def detect_repeated_failed_logins(self):
        """
        Detect three or more failed logins within five minutes
        for the same username and hostname.

        The first event that reaches the threshold becomes
        the trigger event.
        """

        connection = get_connection()
        cursor = connection.cursor()

        try:
            rows = cursor.execute("""
                SELECT
                    id,
                    username,
                    hostname,
                    event_timestamp
                FROM security_events
                WHERE event_type = 'login_failed'
                ORDER BY event_timestamp, id
            """).fetchall()

            grouped_events = {}

            for row in rows:
                event = dict(row)
                key = (event["username"], event["hostname"])

                grouped_events.setdefault(key, []).append(event)

            detections = []
            window = timedelta(
                minutes=self.CORRELATION_WINDOW_MINUTES
            )

            for (username, hostname), events in grouped_events.items():
                active_window = []
                last_trigger_time = None

                for event in events:
                    event_time = self._parse_timestamp(
                        event["event_timestamp"]
                    )

                    if event_time is None:
                        continue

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
            connection.close()

    def detect_successful_login_after_failures(self):
        """
        Detect successful logins preceded by at least three
        failed attempts within the previous five minutes.

        All preceding failed attempts are retained as evidence.
        """

        connection = get_connection()
        cursor = connection.cursor()

        try:
            rows = cursor.execute("""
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
                ORDER BY event_timestamp, id
            """).fetchall()

            grouped_events = {}

            for row in rows:
                event = dict(row)
                key = (event["username"], event["hostname"])

                grouped_events.setdefault(key, []).append(event)

            detections = []
            window = timedelta(
                minutes=self.CORRELATION_WINDOW_MINUTES
            )

            for (username, hostname), events in grouped_events.items():
                failed_events = []

                for event in events:
                    event_time = self._parse_timestamp(
                        event["event_timestamp"]
                    )

                    if event_time is None:
                        continue

                    if event["event_type"] == "login_failed":
                        failed_events.append({
                            "id": event["id"],
                            "timestamp": event_time
                        })

                    elif event["event_type"] == "login_success":
                        preceding_failures = [
                            failure
                            for failure in failed_events
                            if timedelta(0)
                            < event_time - failure["timestamp"]
                            <= window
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
            connection.close()

    def detect_privilege_changes(self):
        """
        Detect account privilege changes that may require
        security investigation.
        """

        connection = get_connection()
        cursor = connection.cursor()

        try:
            return cursor.execute("""
                SELECT
                    id,
                    username,
                    hostname,
                    event_timestamp,
                    severity,
                    description
                FROM security_events
                WHERE event_type = 'privilege_change'
                ORDER BY event_timestamp DESC
            """).fetchall()

        finally:
            connection.close()

    def detect_unexpected_service_activity(self):
        """
        Detect service-start events that may require
        security investigation.
        """

        connection = get_connection()
        cursor = connection.cursor()

        try:
            return cursor.execute("""
                SELECT
                    id,
                    username,
                    hostname,
                    event_timestamp,
                    severity,
                    description
                FROM security_events
                WHERE event_type = 'service_started'
                ORDER BY event_timestamp DESC
            """).fetchall()

        finally:
            connection.close()

    def generate_alert(
        self,
        event_id,
        rule_name,
        title,
        description,
        severity,
        evidence_event_ids=None
    ):
        """
        Create or retrieve an alert and associate all
        its trigger and supporting evidence events.
        """

        connection = get_connection()
        cursor = connection.cursor()

        try:
            evidence_ids = list(evidence_event_ids or [])

            if event_id not in evidence_ids:
                evidence_ids.append(event_id)

            # Remove duplicate event IDs while preserving order.
            evidence_ids = list(dict.fromkeys(evidence_ids))

            cursor.execute("""
                SELECT id
                FROM alerts
                WHERE event_id = ?
                AND rule_name = ?
            """, (event_id, rule_name))

            existing_alert = cursor.fetchone()
            is_new_alert = existing_alert is None

            if is_new_alert:
                cursor.execute("""
                    INSERT INTO alerts (
                        event_id,
                        rule_name,
                        title,
                        description,
                        severity
                    )
                    VALUES (?, ?, ?, ?, ?)
                """, (
                    event_id,
                    rule_name,
                    title,
                    description,
                    severity
                ))

                alert_id = cursor.lastrowid

            else:
                alert_id = existing_alert["id"]

            for evidence_id in evidence_ids:
                evidence_role = (
                    "trigger"
                    if evidence_id == event_id
                    else "supporting"
                )

                cursor.execute("""
                    INSERT OR IGNORE INTO alert_evidence (
                        alert_id,
                        event_id,
                        evidence_role
                    )
                    VALUES (?, ?, ?)
                """, (
                    alert_id,
                    evidence_id,
                    evidence_role
                ))

            connection.commit()

            if is_new_alert:
                self.alerts_generated += 1

            return alert_id

        except Exception as error:
            connection.rollback()
            print("Alert generation failed:", error)
            raise

        finally:
            connection.close()

    def run_all_detections(self):
        """
        Execute all detection rules and generate alerts
        with their associated evidence.
        """

        self.alerts_generated = 0

        detection_groups = [
            {
                "rule_name": "repeated_failed_login_detection",
                "title": "Repeated Failed Login Attempts",
                "severity": "Medium",
                "events": self.detect_repeated_failed_logins()
            },
            {
                "rule_name": "successful_login_after_failures_detection",
                "title": "Successful Login After Repeated Failures",
                "severity": "Medium",
                "events": self.detect_successful_login_after_failures()
            },
            {
                "rule_name": "privilege_change_detection",
                "title": "Unexpected Privilege Change",
                "events": self.detect_privilege_changes()
            },
            {
                "rule_name": "unexpected_service_activity_detection",
                "title": "Unexpected Service Activity",
                "events": self.detect_unexpected_service_activity()
            }
        ]

        results_by_rule = {}
        total_detections = 0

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

                self.generate_alert(
                    event_id=event_id,
                    rule_name=rule_name,
                    title=group["title"],
                    description=description,
                    severity=severity,
                    evidence_event_ids=evidence_ids
                )

        return {
            "rules_executed": len(detection_groups),
            "total_detections": total_detections,
            "new_alerts_generated": self.alerts_generated,
            "results_by_rule": results_by_rule
        }
