from database.db import get_connection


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
            cursor = connection.cursor()
            cursor.execute("""
                SELECT *
                FROM incident_investigations
                WHERE incident_id = ?
            """, (incident_id,))

            row = cursor.fetchone()
            return dict(row) if row else None

        finally:
            connection.close()

    def save_draft(self, incident_id, data):
        """Create or update an investigation worksheet draft."""
        cleaned = self._clean_data(data)
        connection = get_connection()

        try:
            cursor = connection.cursor()

            cursor.execute(
                "SELECT id FROM incidents WHERE id = ?",
                (incident_id,)
            )

            if cursor.fetchone() is None:
                raise ValueError(
                    f"Incident {incident_id} does not exist."
                )

            cursor.execute("""
                SELECT id, review_status
                FROM incident_investigations
                WHERE incident_id = ?
            """, (incident_id,))

            existing = cursor.fetchone()

            if existing and existing["review_status"] != "Draft":
                raise ValueError(
                    "Only draft worksheets can be edited."
                )

            if existing:
                cursor.execute("""
                    UPDATE incident_investigations
                    SET analyst_name = ?,
                        investigation_summary = ?,
                        suspicious_indicators = ?,
                        potential_impact = ?,
                        recommended_actions = ?,
                        additional_observations = ?,
                        updated_at = CURRENT_TIMESTAMP
                    WHERE incident_id = ?
                """, (
                    cleaned["analyst_name"],
                    cleaned["investigation_summary"],
                    cleaned["suspicious_indicators"],
                    cleaned["potential_impact"],
                    cleaned["recommended_actions"],
                    cleaned["additional_observations"],
                    incident_id
                ))

            else:
                cursor.execute("""
                    INSERT INTO incident_investigations (
                        incident_id,
                        analyst_name,
                        investigation_summary,
                        suspicious_indicators,
                        potential_impact,
                        recommended_actions,
                        additional_observations
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                """, (
                    incident_id,
                    cleaned["analyst_name"],
                    cleaned["investigation_summary"],
                    cleaned["suspicious_indicators"],
                    cleaned["potential_impact"],
                    cleaned["recommended_actions"],
                    cleaned["additional_observations"]
                ))

            connection.commit()
            return True

        except Exception:
            connection.rollback()
            raise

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
            cursor = connection.cursor()

            cursor.execute(
                "SELECT id FROM incidents WHERE id = ?",
                (incident_id,)
            )

            if cursor.fetchone() is None:
                raise ValueError(
                    f"Incident {incident_id} does not exist."
                )

            cursor.execute("""
                SELECT id, review_status
                FROM incident_investigations
                WHERE incident_id = ?
            """, (incident_id,))

            existing = cursor.fetchone()

            if existing and existing["review_status"] != "Draft":
                raise ValueError(
                    "Only draft worksheets can be submitted."
                )

            if existing:
                cursor.execute("""
                    UPDATE incident_investigations
                    SET analyst_name = ?,
                        investigation_summary = ?,
                        suspicious_indicators = ?,
                        potential_impact = ?,
                        recommended_actions = ?,
                        additional_observations = ?,
                        review_status = 'Submitted for Review',
                        submitted_at = CURRENT_TIMESTAMP,
                        updated_at = CURRENT_TIMESTAMP
                    WHERE incident_id = ?
                """, (
                    cleaned["analyst_name"],
                    cleaned["investigation_summary"],
                    cleaned["suspicious_indicators"],
                    cleaned["potential_impact"],
                    cleaned["recommended_actions"],
                    cleaned["additional_observations"],
                    incident_id
                ))

            else:
                cursor.execute("""
                    INSERT INTO incident_investigations (
                        incident_id,
                        analyst_name,
                        investigation_summary,
                        suspicious_indicators,
                        potential_impact,
                        recommended_actions,
                        additional_observations,
                        review_status,
                        submitted_at
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?,
                            'Submitted for Review',
                            CURRENT_TIMESTAMP)
                """, (
                    incident_id,
                    cleaned["analyst_name"],
                    cleaned["investigation_summary"],
                    cleaned["suspicious_indicators"],
                    cleaned["potential_impact"],
                    cleaned["recommended_actions"],
                    cleaned["additional_observations"]
                ))

            connection.commit()
            return True

        except Exception:
            connection.rollback()
            raise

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
            cursor = connection.cursor()

            cursor.execute("""
                UPDATE incident_investigations
                SET review_status = 'Reviewed',
                    reviewer_name = ?,
                    review_notes = ?,
                    reviewed_at = CURRENT_TIMESTAMP,
                    updated_at = CURRENT_TIMESTAMP
                WHERE incident_id = ?
                  AND review_status = 'Submitted for Review'
            """, (
                reviewer_name,
                review_notes,
                incident_id
            ))

            if cursor.rowcount == 0:
                raise ValueError(
                    "No submitted worksheet exists for this incident."
                )

            connection.commit()
            return True

        except Exception:
            connection.rollback()
            raise

        finally:
            connection.close()
