import hashlib
import json
from datetime import datetime
from pathlib import Path

from database.db import get_connection


class LogProcessor:
    """
    Processes approved JSON Lines security logs for SecureWatch.

    Supports:
    - JSONL parsing and validation
    - Event normalization
    - SHA-256 duplicate file detection
    - Partial imports
    - Import history tracking
    - Atomic database transactions
    """

    MAX_FILE_SIZE = 5 * 1024 * 1024
    MAX_REPORTED_ERRORS = 50

    def __init__(self):
        self.processed_events = 0
        self.failed_events = 0
        self.errors = []

    def _reset_counters(self):
        """Reset counters and errors before processing a file."""

        self.processed_events = 0
        self.failed_events = 0
        self.errors = []

    def _record_error(self, line_number, message):
        """Record a validation error without creating unlimited output."""

        self.failed_events += 1

        if len(self.errors) < self.MAX_REPORTED_ERRORS:
            self.errors.append({
                "line": line_number,
                "message": str(message)
            })

    def _parse_content(self, content):
        """
        Decode and parse JSONL content.

        Only JSON objects are accepted as security events.
        Empty lines are ignored.
        """

        if isinstance(content, str):
            content = content.encode("utf-8")

        if not isinstance(content, bytes):
            raise TypeError("File content must be bytes or text")

        if len(content) > self.MAX_FILE_SIZE:
            raise ValueError("File exceeds the maximum allowed size of 5 MB")

        try:
            text = content.decode("utf-8-sig")
        except UnicodeDecodeError as error:
            raise ValueError("File must contain valid UTF-8 text") from error

        events = []

        for line_number, line in enumerate(text.splitlines(), start=1):

            if not line.strip():
                continue

            try:
                event = json.loads(line)

                if not isinstance(event, dict):
                    raise ValueError("Log record must be a JSON object")

                events.append({
                    "line_number": line_number,
                    "event": event
                })

                self.processed_events += 1

            except (json.JSONDecodeError, ValueError) as error:
                self._record_error(line_number, error)

        return events

    def read_jsonl(self, file_path):
        """
        Read a local JSONL file.

        Retained for compatibility with existing callers.
        """

        self._reset_counters()

        path = Path(file_path)

        if path.suffix.lower() != ".jsonl":
            raise ValueError("Only .jsonl files are supported")

        if path.stat().st_size > self.MAX_FILE_SIZE:
            raise ValueError("File exceeds the maximum allowed size of 5 MB")

        with path.open("rb") as log_file:
            content = log_file.read()

        records = self._parse_content(content)

        return [record["event"] for record in records]

    def normalize_event(self, event, source="JSONL"):
        """
        Convert a raw security event into SecureWatch's
        standard database structure.
        """

        if not isinstance(event, dict):
            raise ValueError("Security event must be a JSON object")

        timestamp = event.get("timestamp") or event.get("event_timestamp")

        if not isinstance(timestamp, str) or not timestamp.strip():
            raise ValueError("Security event is missing a valid timestamp")

        timestamp = timestamp.strip()

        try:
            datetime.fromisoformat(
                timestamp.replace("Z", "+00:00")
            )
        except ValueError as error:
            raise ValueError(
                "Security event contains an invalid ISO 8601 timestamp"
            ) from error

        if not isinstance(source, str) or not source.strip():
            raise ValueError("Event source must be a non-empty string")

        return {
            "source": source.strip(),
            "event_timestamp": timestamp,
            "hostname": event.get("hostname"),
            "username": event.get("username"),
            "event_type": event.get("event_type"),
            "severity": event.get("severity"),
            "description": event.get("description"),
            "raw_event": json.dumps(event, ensure_ascii=False)
        }

    def save_events(self, normalized_events):
        """
        Save normalized events into the database.

        This method remains available for compatibility.
        Import history is handled by process_content().
        """

        if not normalized_events:
            return 0

        connection = get_connection()

        try:
            cursor = connection.cursor()

            for event in normalized_events:
                cursor.execute("""
                    INSERT INTO security_events (
                        source,
                        event_timestamp,
                        hostname,
                        username,
                        event_type,
                        severity,
                        description,
                        raw_event
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """, (
                    event["source"],
                    event["event_timestamp"],
                    event["hostname"],
                    event["username"],
                    event["event_type"],
                    event["severity"],
                    event["description"],
                    event["raw_event"]
                ))

            connection.commit()

            return len(normalized_events)

        except Exception:
            connection.rollback()
            raise

        finally:
            connection.close()

    def _build_result(
        self,
        status,
        saved=0,
        import_id=None,
        file_hash=None,
        already_imported=False
    ):
        """Build a consistent import result."""

        return {
            "status": status,
            "processed": self.processed_events,
            "failed": self.failed_events,
            "saved": saved,
            "errors": self.errors.copy(),
            "total_errors": self.failed_events,
            "errors_truncated": (
                self.failed_events > len(self.errors)
            ),
            "import_id": import_id,
            "file_hash": file_hash,
            "already_imported": already_imported
        }

    def process_content(self, content, filename, source="JSONL"):
        """
        Process uploaded file content without writing it to disk.

        Events and import history are stored in one transaction.
        """

        self._reset_counters()

        if not isinstance(filename, str) or not filename.strip():
            raise ValueError("A valid filename is required")

        if Path(filename).suffix.lower() != ".jsonl":
            raise ValueError("Only .jsonl files are supported")

        if not isinstance(source, str) or not source.strip():
            raise ValueError("Event source must be a non-empty string")

        source = source.strip()

        if not isinstance(content, bytes):
            if isinstance(content, str):
                content = content.encode("utf-8")
            else:
                raise TypeError("File content must be bytes or text")

        if len(content) > self.MAX_FILE_SIZE:
            raise ValueError("File exceeds the maximum allowed size of 5 MB")

        file_hash = hashlib.sha256(content).hexdigest()

        records = self._parse_content(content)

        normalized_events = []

        for record in records:
            try:
                normalized = self.normalize_event(
                    record["event"],
                    source=source
                )

                normalized_events.append(normalized)

            except ValueError as error:
                self._record_error(
                    record["line_number"],
                    error
                )

        if normalized_events and self.failed_events == 0:
            status = "completed"
        elif normalized_events:
            status = "partial"
        else:
            status = "failed"

        connection = get_connection()

        try:
            cursor = connection.cursor()

            # Acquire the SQLite write lock before checking duplicates.
            cursor.execute("BEGIN IMMEDIATE")

            cursor.execute("""
                SELECT id, status, imported_at
                FROM log_imports
                WHERE file_hash = ?
            """, (file_hash,))

            existing_import = cursor.fetchone()

            if existing_import:
                connection.rollback()

                result = self._build_result(
                    status="duplicate",
                    file_hash=file_hash,
                    already_imported=True,
                    import_id=existing_import["id"]
                )

                result["previous_status"] = existing_import["status"]
                result["previous_imported_at"] = existing_import["imported_at"]

                return result

            for event in normalized_events:
                cursor.execute("""
                    INSERT INTO security_events (
                        source,
                        event_timestamp,
                        hostname,
                        username,
                        event_type,
                        severity,
                        description,
                        raw_event
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """, (
                    event["source"],
                    event["event_timestamp"],
                    event["hostname"],
                    event["username"],
                    event["event_type"],
                    event["severity"],
                    event["description"],
                    event["raw_event"]
                ))

            cursor.execute("""
                INSERT INTO log_imports (
                    filename,
                    file_hash,
                    source,
                    processed_events,
                    failed_events,
                    saved_events,
                    status
                )
                VALUES (?, ?, ?, ?, ?, ?, ?)
            """, (
                Path(filename).name,
                file_hash,
                source,
                self.processed_events,
                self.failed_events,
                len(normalized_events),
                status
            ))

            import_id = cursor.lastrowid

            # Events and import history commit together.
            connection.commit()

            return self._build_result(
                status=status,
                saved=len(normalized_events),
                import_id=import_id,
                file_hash=file_hash
            )

        except Exception:
            connection.rollback()
            raise

        finally:
            connection.close()

    def process_file(self, file_path, source="JSONL"):
        """
        Process a local approved JSONL file.

        Retained for compatibility with existing callers.
        """

        path = Path(file_path)

        if path.suffix.lower() != ".jsonl":
            raise ValueError("Only .jsonl files are supported")

        if path.stat().st_size > self.MAX_FILE_SIZE:
            raise ValueError("File exceeds the maximum allowed size of 5 MB")

        with path.open("rb") as log_file:
            content = log_file.read()

        return self.process_content(
            content=content,
            filename=path.name,
            source=source
        )