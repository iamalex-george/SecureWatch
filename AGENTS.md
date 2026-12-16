# Repository Guidelines

## Project Structure

- `app.py` and `config.py` define the Flask application and runtime settings.
- `database/` contains the SQLAlchemy engine setup and SQLAlchemy Core table
  metadata. Do not treat a local SQLite file as source code or test data.
- `modules/` contains authentication, ingestion, detection, incident,
  investigation, assessment, and timestamp logic.
- `migrations/` contains the frozen Alembic baseline and later revisions.
- `templates/` and `static/` contain the Jinja UI and CSS.
- `data/sample_logs/` contains synthetic JSONL fixtures; `tests/` contains the
  unittest regression suite; `scripts/` contains maintenance and read-only
  preflight tools.
- `evidence/`, PDF reports, `backups/`, local databases, virtual environments,
  and generated files are artifacts. Review them before publication and do not
  add local database or backup files to Git.

## Development and Tests

Create a virtual environment and install `requirements.txt`. Set
`SECUREWATCH_SECRET_KEY` before importing the Flask app. For SQLite writes,
use a newly created temporary or explicitly disposable database, and verify
its configured path before writing. Do not access `securewatch.db` or
`securewatch-demo-seed.db` for tests. Run the regression suite with:

```sh
python -m unittest discover -s tests -v
```

Tests use isolated temporary SQLite databases. Live PostgreSQL tests are
optional and require `SECUREWATCH_TEST_POSTGRESQL_URL` for a disposable
database named with the `securewatch_test_` prefix. Offline SQL compilation is
not live PostgreSQL verification.

Use four spaces, `snake_case` for functions and variables, and `PascalCase`
for classes. Keep Flask routes focused and reusable behavior in modules or
database code. Preserve existing work; do not reset, discard, stash, or commit
someone else’s changes.

## Database Architecture and Migrations

The application uses SQLAlchemy 2.x connections and SQLAlchemy Core table
metadata. SQLite is the verified local backend and enables foreign keys on
connections. `DATABASE_URL` selects PostgreSQL through Psycopg 3, but live
PostgreSQL runtime compatibility has not been verified.

Alembic revisions are in `migrations/versions/`:

- `0001_baseline` is frozen and must not be edited.
- `0002_alert_identity` enforces unique non-null `(event_id, rule_name)` alert
  identity while allowing multiple NULL event IDs.
- `0003_utc_timestamp_defaults` changes nine database defaults. SQLite uses a
  guarded transactional `writable_schema` edit and does not rebuild tables;
  PostgreSQL uses native default changes.

Alembic does not run automatically. For a new database, configure a new
`SECUREWATCH_SQLITE_PATH` and run `alembic -c alembic.ini upgrade head`. For
adoption, first read and follow `migrations/README.md`: verify a backup, compare
against `0001_baseline`, run the duplicate-alert preflight, then stamp and
upgrade only after review. Never weaken baseline or head preflight checks.

The alert unique index prevents duplicate non-null event/rule pairs. Evidence
links are idempotent. `generate_alert()` persists an alert and its evidence in
its own transaction; `run_all_detections()` reads candidates from a consistent
snapshot and commits all alert/evidence changes in one run-level transaction.
Preserve these boundaries and semantics.

## Timestamp Policy

New event timestamps must have an explicit UTC offset or `Z`. Application
workflow timestamps use UTC ISO text with six fractional digits and trailing
`Z`. Database defaults use the same canonical shape; SQLite's clock is
millisecond precision padded to six fractional digits. Preserve supplied and
historical timestamp values exactly. Do not reinterpret naive historical
values as UTC; time-window detection skips values whose instant is unknown.

## Security and Configuration

Keep secrets in environment variables. `SECUREWATCH_SECRET_KEY` is required;
authentication is disabled by default and requires a configured username and
Werkzeug password hash when enabled. Keep debug mode disabled outside local
development and set `SECUREWATCH_HTTPS_ONLY=1` when HTTPS is used. Use only
synthetic or explicitly approved logs. Do not expose Flask's development
server to untrusted networks or commit credentials, private data, local
databases, staging databases, or machine backups.

## Changes and Review

Make focused changes and add regression tests for behavior changes. Do not
change schema constraints or migration history without an explicit plan and
data-preservation tests. Do not run reset/seed utilities unless specifically
authorized. Commits should use concise imperative subjects; pull requests
should summarize behavior and data impact, verification, and required
configuration or migration steps.
