from sqlalchemy import insert, text, update
from sqlalchemy.dialects.postgresql import insert as postgresql_insert
from sqlalchemy.dialects.sqlite import insert as sqlite_insert

from database.db import get_connection
from database.models import incident_alerts, incident_notes, incidents
from modules.timestamps import timestamp_order_key, utc_timestamp_text


def _insert_do_nothing(connection, table, values, conflict_columns):
    """Build a conflict-safe insert for the supported SQLite/PG dialects."""
    if connection.dialect.name == "sqlite":
        statement = sqlite_insert(table)
    elif connection.dialect.name == "postgresql":
        statement = postgresql_insert(table)
    else:
        raise RuntimeError(
            "Incident linking requires SQLite or PostgreSQL; "
            f"got {connection.dialect.name}."
        )

    return statement.values(**values).on_conflict_do_nothing(
        index_elements=conflict_columns
    )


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
            with connection.begin():
                incident_id = connection.execute(
                    insert(incidents)
                    .values(
                        title=title,
                        severity=severity,
                        summary=summary,
                        opened_at=utc_timestamp_text(),
                    )
                    .returning(incidents.c.id)
                ).scalar_one()

            return incident_id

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
            with connection.begin():
                result = connection.execute(_insert_do_nothing(
                    connection,
                    incident_alerts,
                    {
                        "incident_id": incident_id,
                        "alert_id": alert_id,
                        "linked_at": utc_timestamp_text(),
                    },
                    [incident_alerts.c.incident_id, incident_alerts.c.alert_id],
                ))

            return result.rowcount == 1

        finally:
            connection.close()


    def add_investigation_note(self, incident_id, note_type, note):
        """
        Add an investigation note to an incident.
        """

        connection = get_connection()

        try:
            with connection.begin():
                note_id = connection.execute(
                    insert(incident_notes)
                    .values(
                        incident_id=incident_id,
                        note_type=note_type,
                        note=note,
                        created_at=utc_timestamp_text(),
                    )
                    .returning(incident_notes.c.id)
                ).scalar_one()

            return note_id

        finally:
            connection.close()


    def get_incident_timeline(self, incident_id):
        """
        Retrieve a chronological timeline of actual linked evidence,
        alerts, and investigation notes for an incident.
        """

        connection = get_connection()

        try:
            result = connection.execute(text("""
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
                    WHERE ia.incident_id = :incident_id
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
                    WHERE ia.incident_id = :incident_id

                    UNION ALL

                    SELECT
                        created_at AS timeline_timestamp,
                        'Investigation Note' AS entry_type,
                        COALESCE(note_type, 'General') ||
                        ': ' || note AS details
                    FROM incident_notes
                    WHERE incident_id = :incident_id
                )

                SELECT
                    timeline_timestamp,
                    entry_type,
                    details
                FROM timeline_entries
            """), {"incident_id": incident_id}).mappings().all()

            return sorted(
                (dict(row) for row in result),
                key=lambda row: (
                    timestamp_order_key(row["timeline_timestamp"]),
                    row["entry_type"],
                ),
            )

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
            with connection.begin():
                result = connection.execute(
                    update(incidents)
                    .where(incidents.c.id == incident_id)
                    .values(
                        status=new_status,
                        closed_at=(
                            utc_timestamp_text()
                            if new_status == "Closed"
                            else None
                        ),
                    )
                )

                if result.rowcount == 0:
                    raise ValueError(
                        f"Incident {incident_id} does not exist."
                    )

            return True

        finally:
            connection.close()
