from sqlalchemy import insert, select, update

from database.db import get_connection
from database.models import incident_investigations, incidents
from modules.timestamps import utc_timestamp_text


class IncidentInvestigation:
    """
    Manage analyst investigation worksheets and their review workflow.
    One worksheet is permitted per incident.
    """

    FIELDS = (
        "analyst_name",
        "investigation_summary",
        "suspicious_indicators",
        "potential_impact",
        "recommended_actions",
        "additional_observations",
    )

    REQUIRED_FOR_SUBMISSION = (
        "analyst_name",
        "investigation_summary",
        "suspicious_indicators",
        "potential_impact",
        "recommended_actions",
    )

    def _clean_data(self, data):
        """Normalize worksheet input fields."""
        return {
            field: (data.get(field) or "").strip()
            for field in self.FIELDS
        }

    def get_worksheet(self, incident_id):
        """Retrieve the worksheet belonging to an incident."""
        connection = get_connection()

        try:
            row = connection.execute(
                select(incident_investigations).where(
                    incident_investigations.c.incident_id == incident_id
                )
            ).mappings().first()
            return dict(row) if row else None

        finally:
            connection.close()

    def save_draft(self, incident_id, data):
        """Create or update an investigation worksheet draft."""
        cleaned = self._clean_data(data)
        connection = get_connection()

        try:
            with connection.begin():
                exists = connection.execute(
                    select(incidents.c.id).where(incidents.c.id == incident_id)
                ).first()
                if exists is None:
                    raise ValueError(
                        f"Incident {incident_id} does not exist."
                    )

                existing = connection.execute(
                    select(
                        incident_investigations.c.id,
                        incident_investigations.c.review_status,
                    ).where(
                        incident_investigations.c.incident_id == incident_id
                    )
                ).mappings().first()

                if existing and existing["review_status"] != "Draft":
                    raise ValueError(
                        "Only draft worksheets can be edited."
                    )

                values = {
                    field: cleaned[field]
                    for field in self.FIELDS
                }
                if existing:
                    result = connection.execute(
                        update(incident_investigations)
                        .where(
                            incident_investigations.c.incident_id == incident_id,
                            incident_investigations.c.review_status == "Draft",
                        )
                        .values(
                            **values,
                            updated_at=utc_timestamp_text(),
                        )
                    )
                    if result.rowcount == 0:
                        raise ValueError(
                            "Only draft worksheets can be edited."
                        )
                else:
                    connection.execute(
                        insert(incident_investigations).values(
                            incident_id=incident_id,
                            **values,
                            created_at=utc_timestamp_text(),
                            updated_at=utc_timestamp_text(),
                        )
                    )

            return True

        finally:
            connection.close()

    def submit_for_review(self, incident_id, data):
        """Save a completed draft and submit it for senior review."""
        cleaned = self._clean_data(data)

        missing = [
            field for field in self.REQUIRED_FOR_SUBMISSION
            if not cleaned[field]
        ]

        if missing:
            raise ValueError(
                "Complete all required investigation fields before "
                "submission: " + ", ".join(missing)
            )

        connection = get_connection()

        try:
            with connection.begin():
                exists = connection.execute(
                    select(incidents.c.id).where(incidents.c.id == incident_id)
                ).first()
                if exists is None:
                    raise ValueError(
                        f"Incident {incident_id} does not exist."
                    )

                existing = connection.execute(
                    select(
                        incident_investigations.c.id,
                        incident_investigations.c.review_status,
                    ).where(
                        incident_investigations.c.incident_id == incident_id
                    )
                ).mappings().first()

                if existing and existing["review_status"] != "Draft":
                    raise ValueError(
                        "Only draft worksheets can be submitted."
                    )

                values = {
                    field: cleaned[field]
                    for field in self.FIELDS
                }
                if existing:
                    result = connection.execute(
                        update(incident_investigations)
                        .where(
                            incident_investigations.c.incident_id == incident_id,
                            incident_investigations.c.review_status == "Draft",
                        )
                        .values(
                            **values,
                            review_status="Submitted for Review",
                            submitted_at=utc_timestamp_text(),
                            updated_at=utc_timestamp_text(),
                        )
                    )
                    if result.rowcount == 0:
                        raise ValueError(
                            "Only draft worksheets can be submitted."
                        )
                else:
                    connection.execute(
                        insert(incident_investigations).values(
                            incident_id=incident_id,
                            **values,
                            review_status="Submitted for Review",
                            submitted_at=utc_timestamp_text(),
                            created_at=utc_timestamp_text(),
                            updated_at=utc_timestamp_text(),
                        )
                    )

            return True

        finally:
            connection.close()

    def mark_reviewed(self, incident_id, reviewer_name, review_notes):
        """Record a review of a submitted investigation worksheet."""
        reviewer_name = (reviewer_name or "").strip()
        review_notes = (review_notes or "").strip()

        if not reviewer_name:
            raise ValueError("Reviewer name is required.")

        if not review_notes:
            raise ValueError("Review notes are required.")

        connection = get_connection()

        try:
            with connection.begin():
                result = connection.execute(
                    update(incident_investigations)
                    .where(
                        incident_investigations.c.incident_id == incident_id,
                        incident_investigations.c.review_status == "Submitted for Review",
                    )
                    .values(
                        review_status="Reviewed",
                        reviewer_name=reviewer_name,
                        review_notes=review_notes,
                        reviewed_at=utc_timestamp_text(),
                        updated_at=utc_timestamp_text(),
                    )
                )

                if result.rowcount == 0:
                    raise ValueError(
                        "No submitted worksheet exists for this incident."
                    )

            return True

        finally:
            connection.close()
