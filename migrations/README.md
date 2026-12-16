# Database migrations

Alembic revisions in `versions/` are the source of truth for database schema
changes. `0001_baseline` describes the eight-table baseline and is frozen; do
not edit it to represent later revisions. Its downgrade intentionally refuses
to drop tables because an existing installation may have been stamped at the
baseline.

Migration settings come from `database.settings` and do not require a Flask
secret. SQLite is selected when `DATABASE_URL` is unset. A nonempty
`DATABASE_URL` selects PostgreSQL. Migrations do not run automatically when
the application starts.

## Revisions

- **`0001_baseline`** creates the baseline schema.
- **`0002_alert_identity`** checks for duplicate non-null `(event_id,
  rule_name)` alert keys and then creates a unique index. It does not merge or
  delete alerts. Multiple NULL `event_id` values remain permitted. Offline SQL
  generation cannot perform the duplicate-data check and must not be applied
  without a successful duplicate preflight on the intended database.
- **`0003_utc_timestamp_defaults`** changes only the nine database-generated
  timestamp defaults. It does not rewrite stored timestamp values.
- **`0004_login_rate_limits`** adds a shared table for login throttling.
  Downgrade drops only that throttle state table; it does not change
  application records.
- **`0005_login_attempt_reservations`** adds per-request, expiring reservations
  so concurrent password checks share the five-slot admission limit.
  Downgrade drops only the reservation table.

The SQLite default is
`(strftime('%Y-%m-%dT%H:%M:%f000Z', 'now'))`. SQLite's clock provides
millisecond precision; the expression pads the fractional part to six digits.
The PostgreSQL default is
`to_char(CURRENT_TIMESTAMP AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"')`,
which formats UTC independently of the session timezone.

### SQLite strategy and limitations

SQLite does not provide the migration with a normal `ALTER COLUMN SET
DEFAULT` operation. Revision 0003 therefore uses a guarded transactional
`PRAGMA writable_schema` edit instead of rebuilding tables. It obtains a
`BEGIN IMMEDIATE` write reservation, requires foreign-key enforcement to
already be enabled, validates the exact expected table and column definitions,
and changes exactly nine default expressions in `sqlite_schema`. It advances
`schema_version`, disables `writable_schema`, forces schema parsing, then runs
`PRAGMA integrity_check` and `PRAGMA foreign_key_check`. It does not disable
foreign keys, rebuild tables, or rewrite table rows.

This implementation was exercised with SQLite 3.46.1. The project does not
declare a minimum SQLite version, and other SQLite versions have not been
verified. Direct schema-text edits are deliberately strict: if a table,
column, or expected default is missing or differs from the frozen definition,
the migration refuses to proceed. Do not relax these checks to accommodate an
unknown schema; investigate with a disposable copy and a reviewed migration
plan.

PostgreSQL uses native `ALTER COLUMN SET DEFAULT` changes rather than the
SQLite procedure. PostgreSQL runtime behavior is not considered verified
without live testing against an explicitly configured disposable PostgreSQL
database. Offline SQL compilation is not runtime verification.

## Fresh SQLite database

Use a new path, never the repository's protected working database or demo
seed. The migration environment refuses those protected paths before opening
them.

```sh
export SECUREWATCH_SQLITE_PATH="$PWD/database/securewatch-local.db"
alembic -c alembic.ini upgrade head
```

Do not call `metadata.create_all()` or `create_tables()` first; Alembic's
baseline creates the schema. The generated database file is local data and is
ignored by Git. Configure `SECUREWATCH_SECRET_KEY` separately before starting
the Flask application.

## Existing baseline adoption

Do not use this procedure against the repository's protected database files.
For an actual installation, use a verified backup and rehearse the complete
procedure on an isolated copy first:

1. Stop all writers. Make and verify a restorable backup. Keep it until all
   post-migration checks are complete.
2. Create a disposable copy of the installation database. Set
   `SECUREWATCH_SQLITE_PATH` to that copy and run the read-only baseline check:

   ```sh
   SECUREWATCH_SQLITE_PATH=/path/to/disposable-copy.db \
       python scripts/database_preflight.py schema --revision 0001_baseline
   ```

   Before stamping, the preflight compares with the frozen baseline metadata,
   including original timestamp defaults and absence of the alert identity
   index. It also checks SQLite integrity, foreign keys, and the six expected
   AUTOINCREMENT tables. A mismatch or nonzero exit means **do not stamp**.
3. Review the report against the backup: table counts, IDs, defaults,
   relationships, indexes, constraints, and timestamps. The preflight refuses
   the repository's protected `securewatch.db` and
   `securewatch-demo-seed.db` paths.
4. Check duplicate alert groups on the disposable copy:

   ```sh
   SECUREWATCH_SQLITE_PATH=/path/to/disposable-copy.db \
       python scripts/database_preflight.py duplicate-alerts
   ```

   Stop for any duplicate non-null `(event_id, rule_name)` group. No alerts,
   evidence, or incident links are automatically merged or deleted.
5. Only after baseline comparison, duplicate review, and backup verification,
   stamp the existing baseline and upgrade normally:

   ```sh
   SECUREWATCH_SQLITE_PATH=/path/to/disposable-copy.db \
       alembic -c alembic.ini stamp 0001_baseline
   SECUREWATCH_SQLITE_PATH=/path/to/disposable-copy.db \
       alembic -c alembic.ini upgrade head
   SECUREWATCH_SQLITE_PATH=/path/to/disposable-copy.db \
       alembic -c alembic.ini current
   SECUREWATCH_SQLITE_PATH=/path/to/disposable-copy.db \
       python scripts/database_preflight.py schema
   ```

The baseline preflight is explicit and is only for pre-stamp adoption. The
default schema preflight compares strictly against current head metadata; do
not weaken that comparison. After stamping `0001_baseline`, normal upgrade
applies `0002_alert_identity`, `0003_utc_timestamp_defaults`,
`0004_login_rate_limits`, and `0005_login_attempt_reservations`.

## PostgreSQL configuration and limitations

Set a nonempty `DATABASE_URL` using a PostgreSQL/Psycopg 3 URL. Optional
connection settings are `SECUREWATCH_DATABASE_SSLMODE` (default `require`),
`SECUREWATCH_DATABASE_CONNECT_TIMEOUT` (default `10` seconds), and
`SECUREWATCH_DATABASE_PREPARE_THRESHOLD` (default `none`). Keep credentials in
a secret manager or environment, never in tracked configuration.

Before adopting an existing PostgreSQL schema, use a verified backup and a
disposable clone. The read-only preflight must match baseline metadata before
stamping. PostgreSQL support is not live-verified by the SQLite regression
suite or offline SQL output. The optional test suite uses only
`SECUREWATCH_TEST_POSTGRESQL_URL` when explicitly set and requires a disposable
database whose name starts with `securewatch_test_`.

## Downgrade, backup, and recovery

Rehearse upgrades and downgrades on disposable databases before applying them
to an installation. Revision 0003's downgrade restores the prior
`CURRENT_TIMESTAMP` defaults; it does not rewrite historical values. Downgrade
from revision 0002 removes the alert unique index and therefore permits future
duplicate non-null alert keys. The frozen baseline cannot be downgraded to an
empty database.

The 0003 SQLite change is transactional. On an exception, Alembic should roll
back the schema-text updates and schema-version change; always verify the
revision, schema, `PRAGMA integrity_check`, and `PRAGMA foreign_key_check`
after a failure. If an upgrade is interrupted or any data/schema check fails,
stop writers and restore the verified backup using the database's documented
restore process. Do not attempt ad hoc edits to `sqlite_schema` or automatic
data repair.

SQLite migrations do not transfer records to PostgreSQL. Verify row counts,
IDs, `sqlite_sequence` high-water values, foreign keys, indexes, constraints,
relationships, and historical timestamps on a disposable copy before and
after migration.
