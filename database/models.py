
from database.db import get_connection


def create_tables():
    """
    Create the main SecureWatch database tables.
    """

    connection = get_connection()
    cursor = connection.cursor()

    try:
        # Table 1: Security events
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS security_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                source TEXT NOT NULL,
                event_timestamp TEXT NOT NULL,
                hostname TEXT,
                username TEXT,
                event_type TEXT,
                severity TEXT,
                description TEXT,
                raw_event TEXT,
                created_at TEXT DEFAULT CURRENT_TIMESTAMP
            )
        """)

        # Table 2: Security alerts
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                event_id INTEGER,
                rule_name TEXT NOT NULL,
                title TEXT NOT NULL,
                description TEXT,
                severity TEXT NOT NULL,
                status TEXT DEFAULT 'Open',
                created_at TEXT DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (event_id)
                    REFERENCES security_events(id)
            )
        """)

        # Table 3: Security incidents
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS incidents (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                title TEXT NOT NULL,
                severity TEXT NOT NULL,
                status TEXT DEFAULT 'Open',
                summary TEXT,
                opened_at TEXT DEFAULT CURRENT_TIMESTAMP,
                closed_at TEXT
            )
        """)

        # Table 4: Link alerts to incidents
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS incident_alerts (
                incident_id INTEGER NOT NULL,
                alert_id INTEGER NOT NULL,
                linked_at TEXT DEFAULT CURRENT_TIMESTAMP,

                PRIMARY KEY (incident_id, alert_id),

                FOREIGN KEY (incident_id)
                    REFERENCES incidents(id),

                FOREIGN KEY (alert_id)
                    REFERENCES alerts(id)
            )
        """)

        # Table 5: Incident investigation notes
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS incident_notes (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                incident_id INTEGER NOT NULL,
                note_type TEXT,
                note TEXT NOT NULL,
                created_at TEXT DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (incident_id)
                    REFERENCES incidents(id)
            )
        """)

        # Table 6: Link security alerts to supporting evidence
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS alert_evidence (
                alert_id INTEGER NOT NULL,
                event_id INTEGER NOT NULL,
                evidence_role TEXT NOT NULL DEFAULT 'supporting',
                linked_at TEXT DEFAULT CURRENT_TIMESTAMP,

                PRIMARY KEY (alert_id, event_id),

                FOREIGN KEY (alert_id)
                    REFERENCES alerts(id),

                FOREIGN KEY (event_id)
                    REFERENCES security_events(id)
            )
        """)

        # Table 7: Log file import history
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS log_imports (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                filename TEXT NOT NULL,
                file_hash TEXT NOT NULL UNIQUE,
                source TEXT NOT NULL,
                processed_events INTEGER NOT NULL DEFAULT 0,
                failed_events INTEGER NOT NULL DEFAULT 0,
                saved_events INTEGER NOT NULL DEFAULT 0,
                status TEXT NOT NULL,
                imported_at TEXT DEFAULT CURRENT_TIMESTAMP
            )
        """)

        # Table 8: Analyst investigation worksheets
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS incident_investigations (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                incident_id INTEGER NOT NULL UNIQUE,

                analyst_name TEXT,
                investigation_summary TEXT,
                suspicious_indicators TEXT,
                potential_impact TEXT,
                recommended_actions TEXT,
                additional_observations TEXT,

                review_status TEXT NOT NULL DEFAULT 'Draft'
                    CHECK (
                        review_status IN (
                            'Draft',
                            'Submitted for Review',
                            'Reviewed'
                        )
                    ),

                submitted_at TEXT,
                reviewer_name TEXT,
                review_notes TEXT,
                reviewed_at TEXT,

                created_at TEXT DEFAULT CURRENT_TIMESTAMP,
                updated_at TEXT DEFAULT CURRENT_TIMESTAMP,

                FOREIGN KEY (incident_id)
                    REFERENCES incidents(id)
            )
        """)

        connection.commit()
        print("SecureWatch database tables created successfully.")

    except Exception as error:
        connection.rollback()
        print("Database table creation failed:", error)
        raise

    finally:
        connection.close()


if __name__ == "__main__":
    create_tables()
