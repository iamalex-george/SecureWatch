"""Incident relationships, worksheet state, assessments, and report routes."""

import unittest

from sqlalchemy import insert, select, func

from tests.regression_support import (
    assert_isolated_database,
    initialize_isolated_schema,
    safe_connection,
)
from database.models import alert_evidence, alerts, incident_alerts, incidents, security_events
from modules.incident_assessment import IncidentAssessment
from modules.incident_investigation import IncidentInvestigation
from modules.incident_manager import IncidentManager
from modules.timestamps import utc_timestamp_text


class IncidentWorkflowIntegrationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from app import app

        cls.app = app

    def setUp(self):
        assert_isolated_database()
        initialize_isolated_schema()
        self.app.config.update(TESTING=True, AUTH_ENABLED=False, WTF_CSRF_ENABLED=False)
        self.client = self.app.test_client()

    def _create_linked_incident(self, title="Synthetic incident"):
        connection = safe_connection()
        try:
            with connection.begin():
                event_id = connection.execute(insert(security_events).values(
                    source="synthetic", event_timestamp="2025-01-01T00:00:00Z",
                    hostname="lab-1", username="analyst", event_type="privilege_change",
                    severity="High", description="Synthetic privilege change",
                ).returning(security_events.c.id)).scalar_one()
                alert_id = connection.execute(insert(alerts).values(
                    event_id=event_id, rule_name="privilege_change_detection",
                    title="Unexpected privilege change", description="Synthetic alert",
                    severity="High", created_at=utc_timestamp_text(),
                ).returning(alerts.c.id)).scalar_one()
                connection.execute(insert(alert_evidence).values(
                    alert_id=alert_id, event_id=event_id, evidence_role="trigger",
                    linked_at=utc_timestamp_text(),
                ))
            incident_id = IncidentManager().create_incident(title, "High", "Synthetic summary")
            self.assertTrue(IncidentManager().link_alert_to_incident(incident_id, alert_id))
            self.assertFalse(IncidentManager().link_alert_to_incident(incident_id, alert_id))
            return incident_id, alert_id, event_id
        finally:
            connection.close()

    def test_incident_timeline_relationships_and_status_lifecycle(self):
        incident_id, alert_id, event_id = self._create_linked_incident()
        manager = IncidentManager()

        self.assertEqual(self.client.get(f"/incidents/{incident_id}").status_code, 200)
        response = self.client.get(f"/alerts/{alert_id}")
        self.assertEqual(response.status_code, 200)
        self.assertIn(f"/incidents/{incident_id}".encode(), response.data)

        timeline = manager.get_incident_timeline(incident_id)
        self.assertEqual([row["entry_type"] for row in timeline], ["Security Event", "Alert"])
        self.assertIn(f"Event ID: {event_id}", timeline[0]["details"])

        self.assertTrue(manager.update_incident_status(incident_id, "In Progress"))
        self.assertTrue(manager.update_incident_status(incident_id, "Closed"))
        connection = safe_connection()
        try:
            incident = connection.execute(select(incidents).where(incidents.c.id == incident_id)).mappings().one()
            self.assertEqual(incident["status"], "Closed")
            self.assertRegex(incident["closed_at"], r"Z$")
        finally:
            connection.close()
        with self.assertRaisesRegex(ValueError, "Invalid incident status"):
            manager.update_incident_status(incident_id, "Unknown")

    def test_worksheet_draft_submission_review_and_state_guards(self):
        incident_id, _, _ = self._create_linked_incident()
        workflow = IncidentInvestigation()
        draft = {
            "analyst_name": "Test Analyst",
            "investigation_summary": "Investigated synthetic activity",
            "suspicious_indicators": "Privilege change",
            "potential_impact": "Unauthorized access",
            "recommended_actions": "Review access",
            "additional_observations": "No production data",
        }
        response = self.client.post(
            f"/incidents/{incident_id}/investigation",
            data={"action": "save_draft", **draft},
            follow_redirects=True,
        )
        self.assertEqual(response.status_code, 200)
        self.assertIsNotNone(workflow.get_worksheet(incident_id))

        with self.assertRaisesRegex(ValueError, "required investigation fields"):
            workflow.submit_for_review(incident_id, {"analyst_name": "Analyst"})
        self.assertTrue(workflow.submit_for_review(incident_id, draft))
        self.assertEqual(workflow.get_worksheet(incident_id)["review_status"], "Submitted for Review")
        with self.assertRaisesRegex(ValueError, "Only draft worksheets"):
            workflow.save_draft(incident_id, draft)
        self.assertTrue(workflow.mark_reviewed(incident_id, "Reviewer", "Reviewed synthetic evidence"))
        self.assertEqual(workflow.get_worksheet(incident_id)["review_status"], "Reviewed")
        with self.assertRaisesRegex(ValueError, "No submitted worksheet"):
            workflow.mark_reviewed(incident_id, "Second reviewer", "Repeat")

    def test_assessment_and_html_report_include_evidence_and_escape_content(self):
        incident_id, alert_id, event_id = self._create_linked_incident("<script>alert('x')</script>")
        assessment = IncidentAssessment().generate_assessment_report(incident_id)
        self.assertEqual(assessment["evidence_inventory"]["unique_event_count"], 1)
        self.assertEqual(assessment["evidence_inventory"]["event_ids"], [event_id])
        self.assertEqual(assessment["incident"]["id"], incident_id)

        self.assertEqual(self.client.get(f"/incidents/{incident_id}/assessment").status_code, 200)
        response = self.client.get(f"/incidents/{incident_id}/report/download")
        self.assertEqual(response.status_code, 200)
        self.assertIn("text/html", response.headers["Content-Type"])
        self.assertIn(f"SecureWatch_Incident_{incident_id}_Report.html", response.headers["Content-Disposition"])
        self.assertIn(b"&lt;script&gt;", response.data)
        self.assertNotIn(b"<script>alert('x')</script>", response.data)

        connection = safe_connection()
        try:
            self.assertEqual(connection.execute(
                select(func.count()).select_from(incident_alerts).where(incident_alerts.c.alert_id == alert_id)
            ).scalar_one(), 1)
        finally:
            connection.close()

    def test_empty_incident_assessment_and_report_are_renderable(self):
        incident_id = IncidentManager().create_incident("No evidence", "Low", "Empty case")
        result = self.client.get(f"/incidents/{incident_id}/assessment")
        self.assertEqual(result.status_code, 200)
        report = self.client.get(f"/incidents/{incident_id}/report/download")
        self.assertEqual(report.status_code, 200)
        self.assertIn(b"No evidence", report.data)


if __name__ == "__main__":
    unittest.main()
