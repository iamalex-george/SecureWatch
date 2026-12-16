from flask import (
    Flask,
    render_template,
    abort,
    request,
    redirect,
    url_for,
    flash,
    get_flashed_messages,
    make_response
)

from flask_wtf.csrf import CSRFProtect
from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError
from werkzeug.utils import secure_filename

from database.db import get_connection
from modules.incident_manager import IncidentManager
from modules.incident_assessment import IncidentAssessment
from modules.incident_investigation import IncidentInvestigation
from modules.log_processor import LogProcessor
from modules.timestamps import timestamp_order_key, utc_timestamp_text
from modules.auth import auth_bp
from modules.proxy import configure_client_ip_proxy

app = Flask(__name__)
app.config.from_object("config")
app.wsgi_app = configure_client_ip_proxy(
    app.wsgi_app,
    app.config["TRUSTED_PROXY_HOPS"],
)

csrf = CSRFProtect(app)

app.register_blueprint(auth_bp)


def _recent_events_by_timestamp(connection, limit=10, batch_size=500):
    """Scan events in bounded batches and retain only the newest rows.

    Text timestamps cannot be safely limited or ordered by SQL across mixed
    offsets. Batching avoids materializing the full event table in memory.
    """
    if limit <= 0:
        return []
    if batch_size <= 0:
        raise ValueError("batch_size must be a positive integer")

    recent = []
    last_id = None

    while True:
        if last_id is None:
            rows = connection.execute(text("""
                SELECT id, event_timestamp, hostname, username, event_type, severity
                FROM security_events
                ORDER BY id
                LIMIT :batch_size
            """), {"batch_size": batch_size}).mappings().all()
        else:
            rows = connection.execute(text("""
                SELECT id, event_timestamp, hostname, username, event_type, severity
                FROM security_events
                WHERE id > :last_id
                ORDER BY id
                LIMIT :batch_size
            """), {
                "last_id": last_id,
                "batch_size": batch_size,
            }).mappings().all()
        if not rows:
            break

        batch = [dict(row) for row in rows]
        last_id = batch[-1]["id"]
        recent = sorted(
            recent + batch,
            key=lambda row: (
                timestamp_order_key(row["event_timestamp"]), row["id"]
            ),
            reverse=True,
        )[:limit]

    return recent


@app.context_processor
def inject_available_endpoints():
    return {
        "available_endpoints": list(app.view_functions.keys())
    }


@app.route("/")
def home():
    connection = get_connection()

    try:
        # Total security events
        total_events = connection.execute(text("""
            SELECT COUNT(*) AS total
            FROM security_events
        """)).mappings().one()["total"]

        # Total security alerts
        total_alerts = connection.execute(text("""
            SELECT COUNT(*) AS total
            FROM alerts
        """)).mappings().one()["total"]

        # Total security incidents
        total_incidents = connection.execute(text("""
            SELECT COUNT(*) AS total
            FROM incidents
        """)).mappings().one()["total"]

        # Open incidents
        open_incidents = connection.execute(text("""
            SELECT COUNT(*) AS total
            FROM incidents
            WHERE status = 'Open'
        """)).mappings().one()["total"]

        # Alert severity distribution
        alert_severity = connection.execute(text("""
            SELECT severity, COUNT(*) AS total
            FROM alerts
            GROUP BY severity
        """)).mappings().all()
        alert_severity = [dict(row) for row in alert_severity]

        # Recent security events
        recent_events = _recent_events_by_timestamp(connection)

        # Recent incidents
        recent_incidents = connection.execute(text("""
            SELECT
                id,
                title,
                severity,
                status,
                opened_at
            FROM incidents
            ORDER BY id DESC
            LIMIT 5
        """)).mappings().all()
        recent_incidents = [dict(row) for row in recent_incidents]

        return render_template(
            "dashboard.html",
            total_events=total_events,
            total_alerts=total_alerts,
            total_incidents=total_incidents,
            open_incidents=open_incidents,
            alert_severity=alert_severity,
            recent_events=recent_events,
            recent_incidents=recent_incidents
        )

    finally:
        connection.close()


@app.route("/events/upload", methods=["POST"])
def upload_logs():
    uploaded_file = request.files.get("log_file")

    if uploaded_file is None or not uploaded_file.filename:
        flash("Please select a JSONL file to upload.", "error")
        return redirect(url_for("events"))

    filename = secure_filename(uploaded_file.filename)

    if not filename:
        flash("The uploaded filename is invalid.", "error")
        return redirect(url_for("events"))

    allowed_extensions = app.config.get(
        "ALLOWED_EXTENSIONS", {"jsonl"}
    )

    extension = (
        filename.rsplit(".", 1)[-1].lower()
        if "." in filename
        else ""
    )

    if extension not in allowed_extensions:
        flash("Only .jsonl files are supported.", "error")
        return redirect(url_for("events"))

    try:
        content = uploaded_file.read()

        if not content:
            flash("The selected file is empty.", "error")
            return redirect(url_for("events"))

        processor = LogProcessor()

        result = processor.process_content(
            content=content,
            filename=filename,
            source="JSONL Upload"
        )

        display_result = {
            "filename": filename,
            "status": result["status"],
            "processed": result["processed"],
            "failed": result["failed"],
            "saved": result["saved"],
            "already_imported": result["already_imported"],
            "previous_status": result.get("previous_status"),
            "previous_imported_at": result.get("previous_imported_at"),
            "total_errors": result["total_errors"],
            "errors": [
                {
                    "line": error["line"],
                    "message": str(error["message"])[:200]
                }
                for error in result.get("errors", [])[:5]
            ],
            "errors_truncated": (
                result["total_errors"] > 5
            )
        }

        flash(display_result, "import_result")

        return redirect(url_for("events"))

    except (ValueError, TypeError) as error:
        flash(str(error), "error")
        return redirect(url_for("events"))

    except SQLAlchemyError:
        app.logger.exception(
            "Database error while processing uploaded log file."
        )
        flash(
            "The log file could not be imported because of a database error.",
            "error"
        )
        return redirect(url_for("events"))

    except Exception:
        app.logger.exception(
            "Unexpected error while processing uploaded log file."
        )
        flash(
            "An unexpected error occurred while processing the uploaded file.",
            "error"
        )
        return redirect(url_for("events"))


@app.route("/events")
def events():
    connection = get_connection()

    try:
        security_events = connection.execute(text("""
            SELECT
                id,
                event_timestamp,
                hostname,
                username,
                event_type,
                severity,
                description
            FROM security_events
        """)).mappings().all()
        security_events = sorted(
            (dict(row) for row in security_events),
            key=lambda row: (
                timestamp_order_key(row["event_timestamp"]),
                row["id"],
            ),
            reverse=True,
        )

        import_history = connection.execute(text("""
            SELECT
                id,
                filename,
                source,
                processed_events,
                failed_events,
                saved_events,
                status,
                imported_at
            FROM log_imports
            ORDER BY id DESC
            LIMIT 10
        """)).mappings().all()
        import_history = [dict(row) for row in import_history]

        import_results = get_flashed_messages(
            with_categories=True,
            category_filter=["import_result"]
        )

        import_result = (
            import_results[-1][1]
            if import_results
            else None
        )

        return render_template(
            "events.html",
            security_events=security_events,
            import_history=import_history,
            import_result=import_result
        )

    finally:
        connection.close()


@app.route("/alerts")
def alerts():
    connection = get_connection()

    try:
        security_alerts = connection.execute(text("""
            SELECT
                a.id,
                a.event_id,
                a.rule_name,
                a.title,
                a.description,
                a.severity,
                a.status,
                a.created_at,
                COUNT(ae.event_id) AS evidence_count,
                SUM(
                    CASE
                        WHEN ae.evidence_role = 'trigger'
                        THEN 1
                        ELSE 0
                    END
                ) AS trigger_count,
                SUM(
                    CASE
                        WHEN ae.evidence_role = 'supporting'
                        THEN 1
                        ELSE 0
                    END
                ) AS supporting_count
            FROM alerts a
            LEFT JOIN alert_evidence ae
                ON a.id = ae.alert_id
            GROUP BY a.id
            ORDER BY a.id DESC
        """)).mappings().all()
        security_alerts = [dict(row) for row in security_alerts]

        return render_template(
            "alerts.html",
            security_alerts=security_alerts
        )

    finally:
        connection.close()


@app.route("/events/<int:event_id>")
def event_detail(event_id):
    connection = get_connection()

    try:
        event_row = connection.execute(text("""
            SELECT *
            FROM security_events
            WHERE id = :event_id
        """), {"event_id": event_id}).mappings().first()

        if event_row is None:
            abort(404)

        event = dict(event_row)

        related_alerts = connection.execute(text("""
            SELECT
                a.id,
                a.title,
                a.rule_name,
                a.severity,
                a.status,
                ae.evidence_role
            FROM alert_evidence ae
            JOIN alerts a
                ON ae.alert_id = a.id
            WHERE ae.event_id = :event_id
            ORDER BY a.id DESC
        """), {"event_id": event_id}).mappings().all()
        related_alerts = [dict(row) for row in related_alerts]

        related_incidents = connection.execute(text("""
            SELECT DISTINCT
                i.id,
                i.title,
                i.severity,
                i.status
            FROM incidents i
            JOIN incident_alerts ia
                ON i.id = ia.incident_id
            JOIN alert_evidence ae
                ON ia.alert_id = ae.alert_id
            WHERE ae.event_id = :event_id
            ORDER BY i.id DESC
        """), {"event_id": event_id}).mappings().all()
        related_incidents = [dict(row) for row in related_incidents]

        return render_template(
            "event_detail.html",
            event=event,
            related_alerts=related_alerts,
            related_incidents=related_incidents
        )

    finally:
        connection.close()


@app.route("/alerts/<int:alert_id>")
def alert_detail(alert_id):
    connection = get_connection()

    try:
        alert_row = connection.execute(text("""
            SELECT *
            FROM alerts
            WHERE id = :alert_id
        """), {"alert_id": alert_id}).mappings().first()

        if alert_row is None:
            abort(404)

        alert = dict(alert_row)

        evidence_events = connection.execute(text("""
            SELECT
                se.id,
                se.event_timestamp,
                se.source,
                se.hostname,
                se.username,
                se.event_type,
                se.severity,
                se.description,
                ae.evidence_role
            FROM alert_evidence ae
            JOIN security_events se
                ON ae.event_id = se.id
            WHERE ae.alert_id = :alert_id
            ORDER BY se.id ASC
        """), {"alert_id": alert_id}).mappings().all()
        evidence_events = sorted(
            (dict(row) for row in evidence_events),
            key=lambda row: (
                timestamp_order_key(row["event_timestamp"]),
                row["id"],
            ),
        )

        linked_incidents = connection.execute(text("""
            SELECT
                i.id,
                i.title,
                i.severity,
                i.status
            FROM incident_alerts ia
            JOIN incidents i
                ON ia.incident_id = i.id
            WHERE ia.alert_id = :alert_id
            ORDER BY i.id DESC
        """), {"alert_id": alert_id}).mappings().all()
        linked_incidents = [dict(row) for row in linked_incidents]

        return render_template(
            "alert_detail.html",
            alert=alert,
            evidence_events=evidence_events,
            linked_incidents=linked_incidents
        )

    finally:
        connection.close()


@app.route("/incidents")
def incidents():
    connection = get_connection()

    try:
        incident_records = connection.execute(text("""
            SELECT
                i.id,
                i.title,
                i.severity,
                i.status,
                i.summary,
                i.opened_at,
                i.closed_at,
                (
                    SELECT COUNT(*)
                    FROM incident_alerts ia
                    WHERE ia.incident_id = i.id
                ) AS alert_count,
                (
                    SELECT COUNT(*)
                    FROM incident_notes n
                    WHERE n.incident_id = i.id
                ) AS note_count
            FROM incidents i
            ORDER BY i.id DESC
        """)).mappings().all()
        incident_records = [dict(row) for row in incident_records]

        return render_template(
            "incidents.html",
            incident_records=incident_records
        )

    finally:
        connection.close()


@app.route("/incidents/<int:incident_id>")
def incident_detail(incident_id):
    connection = get_connection()

    try:
        incident_row = connection.execute(text("""
            SELECT
                id,
                title,
                severity,
                status,
                summary,
                opened_at,
                closed_at
            FROM incidents
            WHERE id = :incident_id
        """), {"incident_id": incident_id}).mappings().first()

        if incident_row is None:
            abort(404)

        incident = dict(incident_row)

    finally:
        connection.close()

    incident_manager = IncidentManager()

    timeline = incident_manager.get_incident_timeline(
        incident_id
    )

    worksheet = IncidentInvestigation().get_worksheet(
        incident_id
    )

    return render_template(
        "incident_detail.html",
        incident=incident,
        timeline=timeline,
        worksheet=worksheet
    )


@app.route(
    "/incidents/<int:incident_id>/investigation",
    methods=["GET", "POST"]
)
def investigation_worksheet(incident_id):
    connection = get_connection()

    try:
        incident_row = connection.execute(text("""
            SELECT
                id,
                title,
                severity,
                status,
                summary,
                opened_at,
                closed_at
            FROM incidents
            WHERE id = :incident_id
        """), {"incident_id": incident_id}).mappings().first()

        if incident_row is None:
            abort(404)

        incident = dict(incident_row)

    finally:
        connection.close()

    investigation = IncidentInvestigation()

    if request.method == "POST":
        action = request.form.get("action")

        try:
            if action == "save_draft":
                investigation.save_draft(
                    incident_id,
                    request.form
                )

                flash(
                    "Investigation worksheet draft saved successfully.",
                    "success"
                )

            elif action == "submit_review":
                investigation.submit_for_review(
                    incident_id,
                    request.form
                )

                flash(
                    "Investigation worksheet submitted for review.",
                    "success"
                )

            elif action == "mark_reviewed":
                investigation.mark_reviewed(
                    incident_id,
                    request.form.get("reviewer_name"),
                    request.form.get("review_notes")
                )

                flash(
                    "Investigation worksheet marked as reviewed.",
                    "success"
                )

            else:
                flash(
                    "Invalid worksheet action.",
                    "error"
                )

        except ValueError as error:
            flash(str(error), "error")

        return redirect(
            url_for(
                "investigation_worksheet",
                incident_id=incident_id
            )
        )

    worksheet = investigation.get_worksheet(incident_id)

    return render_template(
        "investigation_worksheet.html",
        incident=incident,
        worksheet=worksheet
    )


@app.route("/incidents/<int:incident_id>/assessment")
def incident_assessment(incident_id):
    connection = get_connection()

    try:
        incident_exists = connection.execute(text("""
            SELECT id
            FROM incidents
            WHERE id = :incident_id
        """), {"incident_id": incident_id}).first()

        if incident_exists is None:
            abort(404)

    finally:
        connection.close()

    assessment_engine = IncidentAssessment()

    assessment_report = assessment_engine.generate_assessment_report(
        incident_id
    )

    if assessment_report is None:
        abort(404)

    return render_template(
        "assessment.html",
        report=assessment_report
    )


@app.route("/incidents/<int:incident_id>/report/download")
def download_incident_report(incident_id):
    connection = get_connection()

    try:
        incident_row = connection.execute(text("""
            SELECT id, title, severity, status, summary,
                   opened_at, closed_at
            FROM incidents
            WHERE id = :incident_id
        """), {"incident_id": incident_id}).mappings().first()

        if incident_row is None:
            abort(404)

        incident_details = dict(incident_row)

    finally:
        connection.close()

    assessment_engine = IncidentAssessment()

    assessment_report = assessment_engine.generate_assessment_report(
        incident_id
    )

    if assessment_report is None:
        abort(404)

    investigation = IncidentInvestigation()
    worksheet = investigation.get_worksheet(incident_id)

    generated_at = utc_timestamp_text()

    report_html = render_template(
        "incident_report.html",
        report=assessment_report,
        incident_details=incident_details,
        worksheet=worksheet,
        generated_at=generated_at
    )

    response = make_response(report_html)

    response.headers["Content-Type"] = "text/html; charset=utf-8"
    response.headers["Content-Disposition"] = (
        f'attachment; filename="SecureWatch_Incident_{incident_id}_Report.html"'
    )

    return response


@app.route("/about")
def about():
    return render_template("about.html")


@app.errorhandler(413)
def request_entity_too_large(error):
    flash(
        "Upload rejected. The maximum permitted file size is 5 MB.",
        "error"
    )
    return redirect(url_for("events"))


if __name__ == "__main__":
    app.run(debug=app.config["DEBUG"])
