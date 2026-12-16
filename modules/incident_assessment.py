from sqlalchemy import select

from database.db import get_connection
from database.models import (
    alert_evidence,
    alerts as alerts_table,
    incident_alerts,
    incident_notes,
    incidents,
    security_events,
)
from modules.timestamps import timestamp_order_key


class IncidentAssessment:
    """
    Assess security incidents using their linked alerts,
    security events, and investigation notes.
    """


    def get_incident_context(self, incident_id):
        """
        Retrieve an incident, linked alerts, all associated
        evidence events, and investigation notes.
        """

        connection = get_connection()

        try:
            # Retrieve the incident record.
            incident = connection.execute(
                select(incidents).where(incidents.c.id == incident_id)
            ).mappings().first()

            if incident is None:
                raise ValueError(
                    f"Incident {incident_id} does not exist."
                )

            # Retrieve alerts and every event linked through
            # the alert_evidence relationship.
            evidence_statement = (
                select(
                    alerts_table.c.id.label("alert_id"),
                    alerts_table.c.rule_name,
                    alerts_table.c.title.label("alert_title"),
                    alerts_table.c.description.label("alert_description"),
                    alerts_table.c.severity.label("alert_severity"),
                    alerts_table.c.status.label("alert_status"),
                    alert_evidence.c.evidence_role,
                    security_events.c.id.label("event_id"),
                    security_events.c.source,
                    security_events.c.event_timestamp,
                    security_events.c.hostname,
                    security_events.c.username,
                    security_events.c.event_type,
                    security_events.c.severity.label("event_severity"),
                    security_events.c.description.label("event_description"),
                )
                .select_from(
                    incident_alerts
                    .join(
                        alerts_table,
                        incident_alerts.c.alert_id == alerts_table.c.id,
                    )
                    .outerjoin(
                        alert_evidence,
                        alert_evidence.c.alert_id == alerts_table.c.id,
                    )
                    .outerjoin(
                        security_events,
                        alert_evidence.c.event_id == security_events.c.id,
                    )
                )
                .where(incident_alerts.c.incident_id == incident_id)
                .order_by(alerts_table.c.id)
            )
            evidence = [
                dict(row)
                for row in connection.execute(evidence_statement).mappings().all()
            ]
            evidence.sort(
                key=lambda row: (
                    row["alert_id"],
                    timestamp_order_key(row["event_timestamp"]),
                    row["event_id"] or 0,
                )
            )

            # Retrieve investigation notes.
            notes_statement = (
                select(
                    incident_notes.c.id,
                    incident_notes.c.note_type,
                    incident_notes.c.note,
                    incident_notes.c.created_at,
                )
                .where(incident_notes.c.incident_id == incident_id)
                .order_by(incident_notes.c.id)
            )
            notes = [
                dict(row)
                for row in connection.execute(notes_statement).mappings().all()
            ]
            notes.sort(
                key=lambda row: (
                    timestamp_order_key(row["created_at"]), row["id"]
                )
            )

            # Keep a distinct alert list for existing assessment
            # and response-recommendation methods.
            alerts_statement = (
                select(
                    alerts_table.c.id.label("alert_id"),
                    alerts_table.c.rule_name,
                    alerts_table.c.title.label("alert_title"),
                    alerts_table.c.description.label("alert_description"),
                    alerts_table.c.severity.label("alert_severity"),
                    alerts_table.c.status.label("alert_status"),
                )
                .select_from(
                    incident_alerts.join(
                        alerts_table,
                        incident_alerts.c.alert_id == alerts_table.c.id,
                    )
                )
                .where(incident_alerts.c.incident_id == incident_id)
                .order_by(alerts_table.c.id)
            )
            alerts = connection.execute(alerts_statement).mappings().all()

            return {
                "incident": dict(incident),
                "alerts": [dict(row) for row in alerts],
                "evidence": evidence,
                "notes": notes
            }

        finally:
            connection.close()


    def assess_incident(self, incident_id):
        """
        Evaluate an incident using its linked alerts and
        associated security-event evidence.
        """

        context = self.get_incident_context(incident_id)

        incident = context["incident"]
        alerts = context["alerts"]
        evidence = context["evidence"]

        assessments = {
            "repeated_failed_login_detection": {
                "potential_impact": (
                    "If unauthorized, the activity could indicate "
                    "an attempt to gain access to the account."
                ),
                "unknowns": (
                    "The source of the attempts, the identity of "
                    "the operator, and whether the activity was "
                    "authorized are not established."
                ),
                "priority": "High"
            },

            "successful_login_after_failures_detection": {
                "potential_impact": (
                    "If unauthorized, the successful login could "
                    "provide access to the affected account and "
                    "its permitted resources."
                ),
                "unknowns": (
                    "The identity of the user, authentication "
                    "context, and authorization of the login "
                    "are not established."
                ),
                "priority": "High"
            },

            "privilege_change_detection": {
                "potential_impact": (
                    "If unauthorized, the change could allow "
                    "access to additional system resources or "
                    "administrative capabilities."
                ),
                "unknowns": (
                    "The person or process responsible, the "
                    "previous and new privilege levels, and "
                    "authorization are not established."
                ),
                "priority": "High"
            },

            "unexpected_service_activity_detection": {
                "potential_impact": (
                    "If unauthorized, the service could affect "
                    "system availability or provide an "
                    "unapproved system function."
                ),
                "unknowns": (
                    "The service identity, purpose, configuration, "
                    "and authorization are not established."
                ),
                "priority": "Medium"
            }
        }

        findings = []

        for alert in alerts:
            rule_name = alert["rule_name"]
            assessment = assessments.get(rule_name)

            if assessment is None:
                continue

            # Select evidence associated with this specific alert.
            alert_evidence = [
                item for item in evidence
                if item["alert_id"] == alert["alert_id"]
                and item["event_id"] is not None
            ]

            # Deduplicate event records while preserving their order.
            unique_events = {
                item["event_id"]: item
                for item in alert_evidence
            }

            events = sorted(
                unique_events.values(),
                key=lambda item: (
                    timestamp_order_key(item["event_timestamp"]),
                    item["event_id"]
                )
            )

            event_ids = [item["event_id"] for item in events]

            usernames = sorted({
                item["username"]
                for item in events
                if item["username"]
            })

            hostnames = sorted({
                item["hostname"]
                for item in events
                if item["hostname"]
            })

            event_types = {}

            for item in events:
                event_type = item["event_type"] or "unknown"
                event_types[event_type] = (
                    event_types.get(event_type, 0) + 1
                )

            event_description = ", ".join(
                f"{count} {event_type} event(s)"
                for event_type, count in event_types.items()
            ) or "No linked event records were available"

            evidence_summary = (
                f"{len(events)} unique event(s): {event_description}."
            )

            if usernames:
                evidence_summary += (
                    f" Account(s): {', '.join(usernames)}."
                )

            if hostnames:
                evidence_summary += (
                    f" Host(s): {', '.join(hostnames)}."
                )

            if events:
                first_timestamp = events[0]["event_timestamp"]
                last_timestamp = events[-1]["event_timestamp"]

                observation = (
                    f"{evidence_summary} "
                    f"Recorded between {first_timestamp} "
                    f"and {last_timestamp}."
                )
            else:
                observation = (
                    "The detection alert is linked to this incident, "
                    "but no supporting event records were found."
                )

            evidence_timeline = [
                {
                    "event_id": item["event_id"],
                    "timestamp": item["event_timestamp"],
                    "event_type": item["event_type"],
                    "username": item["username"],
                    "hostname": item["hostname"],
                    "severity": item["event_severity"],
                    "evidence_role": item["evidence_role"]
                }
                for item in events
            ]

            findings.append({
                "alert_id": alert["alert_id"],
                "rule_name": rule_name,
                "alert_title": alert["alert_title"],
                "observation": observation,
                "potential_impact": assessment["potential_impact"],
                "unknowns": assessment["unknowns"],
                "priority": assessment["priority"],
                "evidence_event_count": len(events),
                "evidence_event_ids": event_ids,
                "evidence_summary": evidence_summary,
                "evidence_timeline": evidence_timeline
            })

        priority_order = {
            "High": 3,
            "Medium": 2,
            "Low": 1
        }

        if findings:
            overall_priority = max(
                findings,
                key=lambda finding: priority_order[
                    finding["priority"]
                ]
            )["priority"]
        else:
            overall_priority = "Undetermined"

        return {
            "incident_id": incident["id"],
            "incident_title": incident["title"],
            "incident_severity": incident["severity"],
            "incident_status": incident["status"],
            "overall_priority": overall_priority,
            "findings": findings
        }


    def get_response_recommendations(self, incident_id):
        """
        Generate response recommendations based on
        the detection rules linked to an incident.
        """

        context = self.get_incident_context(incident_id)

        recommendations = {
            "repeated_failed_login_detection": {
                "containment": [
                    "Review the affected account and consider "
                    "temporary access restrictions if unauthorized "
                    "activity is suspected."
                ],
                "eradication": [
                    "If compromise is confirmed, reset affected "
                    "credentials and remove unauthorized access."
                ],
                "recovery": [
                    "Restore legitimate account access after "
                    "verification and security checks."
                ],
                "prevention": [
                    "Apply appropriate account lockout controls, "
                    "authentication monitoring, and multi-factor "
                    "authentication where supported."
                ]
            },

            "successful_login_after_failures_detection": {
                "containment": [
                    "Verify the successful login and consider "
                    "restricting the affected session if it is "
                    "confirmed or strongly suspected to be unauthorized."
                ],
                "eradication": [
                    "If unauthorized access is confirmed, revoke "
                    "untrusted sessions and reset affected credentials."
                ],
                "recovery": [
                    "Verify account integrity and restore legitimate "
                    "access after investigation."
                ],
                "prevention": [
                    "Monitor unusual login sequences and strengthen "
                    "authentication controls."
                ]
            },

            "privilege_change_detection": {
                "containment": [
                    "Review the affected account's privileges and "
                    "restrict excessive access if the change is "
                    "confirmed to be unauthorized."
                ],
                "eradication": [
                    "Revoke unauthorized privileges and investigate "
                    "the process responsible for the change."
                ],
                "recovery": [
                    "Restore the approved privilege configuration "
                    "and verify administrative access."
                ],
                "prevention": [
                    "Apply least-privilege access, periodic privilege "
                    "reviews, and monitoring of administrative changes."
                ]
            },

            "unexpected_service_activity_detection": {
                "containment": [
                    "Identify the service and assess its activity. "
                    "Isolate or stop it only if it is confirmed "
                    "to be unauthorized and doing so is safe."
                ],
                "eradication": [
                    "If malicious activity is confirmed, remove "
                    "unauthorized service components and related "
                    "persistence mechanisms."
                ],
                "recovery": [
                    "Restore approved service configurations and "
                    "verify normal system operation."
                ],
                "prevention": [
                    "Monitor service installation and startup events "
                    "and restrict unauthorized service creation."
                ]
            }
        }

        results = {
            "incident_id": incident_id,
            "recommendations": {
                "containment": [],
                "eradication": [],
                "recovery": [],
                "prevention": []
            }
        }

        for alert in context["alerts"]:
            rule_name = alert["rule_name"]

            rule_recommendations = recommendations.get(rule_name)

            if rule_recommendations is None:
                continue

            for phase, actions in rule_recommendations.items():
                for action in actions:
                    if action not in results["recommendations"][phase]:
                        results["recommendations"][phase].append(action)

        return results


    def generate_assessment_report(self, incident_id):
        """
        Generate a consolidated incident assessment report
        with an evidence inventory.
        """

        assessment = self.assess_incident(incident_id)
        response = self.get_response_recommendations(incident_id)
        context = self.get_incident_context(incident_id)

        # Build a unique event inventory across all linked alerts.
        unique_events = {}

        for item in context["evidence"]:
            event_id = item["event_id"]

            if event_id is not None:
                unique_events[event_id] = item

        events = sorted(
            unique_events.values(),
            key=lambda item: (
                timestamp_order_key(item["event_timestamp"]),
                item["event_id"]
            )
        )

        event_types = {}

        for item in events:
            event_type = item["event_type"] or "unknown"
            event_types[event_type] = (
                event_types.get(event_type, 0) + 1
            )

        usernames = sorted({
            item["username"]
            for item in events
            if item["username"]
        })

        hostnames = sorted({
            item["hostname"]
            for item in events
            if item["hostname"]
        })

        evidence_roles = {
            "trigger": 0,
            "supporting": 0
        }

        for item in context["evidence"]:
            role = item["evidence_role"]

            if role in evidence_roles:
                evidence_roles[role] += 1

        timestamps = [
            item["event_timestamp"]
            for item in events
            if item["event_timestamp"]
        ]

        evidence_inventory = {
            "unique_event_count": len(events),
            "event_ids": [
                item["event_id"] for item in events
            ],
            "event_types": event_types,
            "usernames": usernames,
            "hostnames": hostnames,
            "first_event_timestamp": timestamps[0] if timestamps else None,
            "last_event_timestamp": timestamps[-1] if timestamps else None,
            "evidence_associations": {
                "trigger": evidence_roles["trigger"],
                "supporting": evidence_roles["supporting"]
            }
        }

        return {
            "incident": {
                "id": assessment["incident_id"],
                "title": assessment["incident_title"],
                "severity": assessment["incident_severity"],
                "status": assessment["incident_status"]
            },

            "assessment": {
                "investigation_priority": assessment["overall_priority"],
                "findings": assessment["findings"]
            },

            "investigation_notes": context["notes"],

            "response_recommendations": response["recommendations"],

            "evidence_summary": {
                "linked_alerts": len(context["alerts"]),
                "investigation_notes": len(context["notes"]),
                "assessment_findings": len(assessment["findings"])
            },

            "evidence_inventory": evidence_inventory
        }
