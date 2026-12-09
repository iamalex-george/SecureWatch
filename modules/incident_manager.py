from database.db import get_connection


class IncidentManager:
    """
    Manage security incidents, associated alerts,
    investigation notes, and incident timelines.
    """

    def create_incident(self, title, severity, summary):
        """
        Create a new security incident and return its ID.
        """

        connection = get_connection()

        try:
            cursor = connection.cursor()

            cursor.execute("""
                INSERT INTO incidents (title, severity, summary)
                VALUES (?, ?, ?)
            """, (title, severity, summary))

            incident_id = cursor.lastrowid

            connection.commit()

            return incident_id

        except Exception:
            connection.rollback()
            raise

        finally:
            connection.close()


    def link_alert_to_incident(self, incident_id, alert_id):
        """
        Associate an existing alert with an incident.

        Return True when a new association is created.
        Return False when the association already exists.
        """

        connection = get_connection()

        try:
            cursor = connection.cursor()

            cursor.execute("""
                INSERT OR IGNORE INTO incident_alerts
                (incident_id, alert_id)
                VALUES (?, ?)
            """, (incident_id, alert_id))

            connection.commit()

            return cursor.rowcount == 1

        except Exception:
            connection.rollback()
            raise

        finally:
            connection.close()


    def add_investigation_note(self, incident_id, note_type, note):
        """
        Add an investigation note to an incident.
        """

        connection = get_connection()

        try:
            cursor = connection.cursor()

            cursor.execute("""
                INSERT INTO incident_notes
                (incident_id, note_type, note)
                VALUES (?, ?, ?)
            """, (incident_id, note_type, note))

            connection.commit()

            return cursor.lastrowid

        except Exception:
            connection.rollback()
            raise

        finally:
            connection.close()


    def get_incident_timeline(self, incident_id):
        """
        Retrieve a chronological timeline of actual linked evidence,
        alerts, and investigation notes for an incident.
        """

        connection = get_connection()

        try:
            cursor = connection.cursor()

            cursor.execute("""
                WITH evidence_entries AS (
                    SELECT
                        se.id AS event_id,
                        se.event_timestamp AS timeline_timestamp,
                        'Security Event' AS entry_type,
                        ae.evidence_role AS evidence_role,
                        se.event_type,
                        se.username,
                        se.hostname,
                        se.severity,
                        se.description,
                        a.id AS alert_id,
                        ROW_NUMBER() OVER (
                            PARTITION BY se.id
                            ORDER BY
                                CASE
                                    WHEN ae.evidence_role = 'trigger'
                                    THEN 0
                                    ELSE 1
                                END,
                                a.id
                        ) AS event_rank
                    FROM incident_alerts ia
                    JOIN alerts a
                        ON ia.alert_id = a.id
                    JOIN alert_evidence ae
                        ON ae.alert_id = a.id
                    JOIN security_events se
                        ON ae.event_id = se.id
                    WHERE ia.incident_id = ?
                ),

                timeline_entries AS (

                    SELECT
                        timeline_timestamp,
                        entry_type,
                        'Event ID: ' || event_id ||
                        ' | Alert ID: ' || alert_id ||
                        ' | Evidence Role: ' ||
                        UPPER(evidence_role) ||
                        ' | Event: ' || COALESCE(event_type, 'Unknown') ||
                        ' | User: ' || COALESCE(username, 'Unknown') ||
                        ' | Host: ' || COALESCE(hostname, 'Unknown') ||
                        ' | Severity: ' || COALESCE(severity, 'Unknown') ||
                        ' | ' || COALESCE(description, '') AS details
                    FROM evidence_entries
                    WHERE event_rank = 1

                    UNION ALL

                    SELECT
                        a.created_at AS timeline_timestamp,
                        'Alert' AS entry_type,
                        'Alert ID: ' || a.id ||
                        ' | ' || a.title ||
                        ' | Severity: ' || a.severity ||
                        ' | Status: ' || a.status AS details
                    FROM incident_alerts ia
                    JOIN alerts a
                        ON ia.alert_id = a.id
                    WHERE ia.incident_id = ?

                    UNION ALL

                    SELECT
                        created_at AS timeline_timestamp,
                        'Investigation Note' AS entry_type,
                        COALESCE(note_type, 'General') ||
                        ': ' || note AS details
                    FROM incident_notes
                    WHERE incident_id = ?
                )

                SELECT
                    timeline_timestamp,
                    entry_type,
                    details
                FROM timeline_entries
                ORDER BY
                    datetime(timeline_timestamp),
                    entry_type
            """, (incident_id, incident_id, incident_id))

            return [dict(row) for row in cursor.fetchall()]

        finally:
            connection.close()


    def update_incident_status(self, incident_id, new_status):
        """
        Update an incident's status.

        Supported statuses:
        Open, In Progress, Resolved, Closed.
        """

        allowed_statuses = {
            "Open",
            "In Progress",
            "Resolved",
            "Closed"
        }

        if new_status not in allowed_statuses:
            raise ValueError(
                f"Invalid incident status: {new_status}"
            )

        connection = get_connection()

        try:
            cursor = connection.cursor()

            cursor.execute("""
                UPDATE incidents
                SET status = ?,
                    closed_at = CASE
                        WHEN ? = 'Closed'
                        THEN CURRENT_TIMESTAMP
                        ELSE NULL
                    END
                WHERE id = ?
            """, (new_status, new_status, incident_id))

            if cursor.rowcount == 0:
                raise ValueError(
                    f"Incident {incident_id} does not exist."
                )

            connection.commit()

            return True

        except Exception:
            connection.rollback()
            raise

        finally:
            connection.close()
