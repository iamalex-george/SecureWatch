# SecureWatch

SecureWatch is an educational Mini Security Operations Centre (Mini-SOC)
prototype. It imports JSONL security events, applies a small set of detection
rules, links alerts to evidence, and supports incident investigation,
assessment, and HTML report workflows.

> **Status:** Educational demonstration software. It is not a production SIEM,
> continuously monitored service, or validated incident-response platform.
> Use synthetic or explicitly approved data only.

## Features

- JSONL event import, validation, duplicate detection, and import history.
- Four rule-based detections: repeated failed logins, successful login after
  repeated failures, privilege changes, and unexpected service activity.
- Alert identity by non-null `(event_id, rule_name)`, with linked evidence.
- Incident, investigation worksheet, assessment, and downloadable HTML report
  workflows.
- SQLAlchemy 2.x database access and Alembic schema migrations.
- SQLite local storage; PostgreSQL can be selected through configuration but
  has not been verified against a live PostgreSQL server.

Uploading a file does not automatically run detection. Detection is invoked
separately through the application’s detection workflow or Python API.

## Architecture

```text
Flask routes (app.py)
        ↓
Workflow modules (modules/)
        ↓
SQLAlchemy Core database access (database/db.py, database/models.py)
        ↓
SQLite (verified local backend) or configured PostgreSQL backend

Alembic migrations (migrations/) manage schema changes.
Jinja templates and static assets provide the web interface.
```

The application does not create or migrate tables automatically at startup.
`0001_baseline` is frozen; later revisions add alert identity and UTC timestamp
defaults and shared login throttling state.

## Requirements

- Python 3.13.5 was used for development and verification. Other Python and
  SQLite versions may work but have not been verified here.
- `pip` and a browser.

SQLite is supplied by Python. The project does not declare a minimum SQLite
version; the current migration and regression tests were run with SQLite
3.46.1.

## Clean-clone installation (SQLite)

Clone the repository and enter its directory, then create a virtual
environment and install the pinned dependencies:

```sh
git clone <repository-url> SecureWatch
cd SecureWatch
python3 -m venv venv
source venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
```

Create a new local database at a path that is not the protected demo database,
set a session secret, and apply Alembic migrations:

```sh
export SECUREWATCH_SQLITE_PATH="$PWD/database/securewatch-local.db"
export SECUREWATCH_SECRET_KEY="$(python -c 'import secrets; print(secrets.token_hex(32))')"
export SECUREWATCH_DEBUG=0
alembic -c alembic.ini upgrade head
```

No pre-populated SQLite database is included in this repository. The database
path above is created locally and is ignored by Git. For migration details and
existing-database adoption, see [migrations/README.md](migrations/README.md).

## Configuration

| Variable | Purpose |
| --- | --- |
| `SECUREWATCH_ENV` | Selects `development`, `test`, or `production`; defaults to `development`. Production requires a long secret, PostgreSQL, authentication, debug off, and secure cookies. |
| `SECUREWATCH_SECRET_KEY` | Required Flask session-signing secret. Generate a unique value and keep it outside source control. |
| `SECUREWATCH_SQLITE_PATH` | Optional SQLite file path. When `DATABASE_URL` is unset, the default is `database/securewatch.db`; migrations protect that repository path and the demo-seed path. |
| `DATABASE_URL` | Optional SQLAlchemy PostgreSQL URL. If set, PostgreSQL is selected; an empty value is an error. Use a secret manager for credentials. |
| `SECUREWATCH_DATABASE_SSLMODE` | PostgreSQL SSL mode; defaults to `require`. |
| `SECUREWATCH_DATABASE_CONNECT_TIMEOUT` | Positive PostgreSQL connection timeout in seconds; defaults to `10`. |
| `SECUREWATCH_DATABASE_PREPARE_THRESHOLD` | Psycopg prepared-statement threshold; defaults to `none`. |
| `SECUREWATCH_DEBUG` | Enables Flask debug mode only when set to a truthy value. Keep disabled outside local debugging. |
| `SECUREWATCH_AUTH_ENABLED` | Enables the single configured demo account when truthy; defaults to `False`. |
| `SECUREWATCH_DEMO_USERNAME` | Required when authentication is enabled. |
| `SECUREWATCH_DEMO_PASSWORD_HASH` | Required when authentication is enabled; provide a Werkzeug password hash, never a plaintext password. |
| `SECUREWATCH_HTTPS_ONLY` | Sets the session cookie’s `Secure` attribute when truthy. Enable when the app is served over HTTPS. |
| `SECUREWATCH_MAX_CONTENT_LENGTH` | Upload limit in bytes; defaults to `5242880` (5 MB). Must be a positive integer. |

Authentication is disabled by default for local demonstration use. To enable
the configured account, set `SECUREWATCH_AUTH_ENABLED=1`, set a username, and
generate a hash interactively after installing dependencies:

```sh
export SECUREWATCH_DEMO_USERNAME='analyst'
export SECUREWATCH_DEMO_PASSWORD_HASH="$(python -c 'from getpass import getpass; from werkzeug.security import generate_password_hash; print(generate_password_hash(getpass()))')"
export SECUREWATCH_AUTH_ENABLED=1
```

Production hashes must use Werkzeug PBKDF2-SHA256 or PBKDF2-SHA512 with at
least 1,000,000 iterations, or scrypt with at least `N=32768`, `r=8`, and
`p=1`. Weak or unsupported hashes cause startup to fail. Hashes are not
rewritten automatically.

CSRF protection is enabled for Flask forms. Uploads are limited to 5 MB and
accept `.jsonl` filenames. The session cookie is HTTP-only and SameSite=Lax;
set `SECUREWATCH_HTTPS_ONLY=1` for HTTPS deployments.

Login throttling is stored in the application database and shared across
workers. Five failed attempts from one source IP within 15 minutes trigger a
one-minute cooldown. Short-lived database reservations cap concurrent
password verifications; password hashing runs outside the reservation
transaction. During cooldown, attempts receive the same generic login
response. Once the cooldown expires, the attempt window resets; a successful
login clears that source's failure state while preserving other in-flight
reservations. The source address is stored only as an HMAC digest.

Render requires verified proxy configuration for client-IP throttling. Render
documents that web requests arrive through Cloudflare and Render proxies, that
the socket peer is a proxy address, and that `X-Forwarded-For` carries the
client address. It does not publish an exact trusted-hop count for this
service chain. Production therefore requires `SECUREWATCH_TRUSTED_PROXY_HOPS`
and fails startup if it is missing or zero. Do not set this value until a
hosted test establishes the forwarded chain and confirms that forged
leftmost values are ignored. Only that number of `X-Forwarded-For` values is
trusted; forwarded host, scheme, and prefix headers remain untrusted.

## Run locally

With the virtual environment active, database migrated, and required secret
set, start the local development server:

```sh
python app.py
```

Open <http://127.0.0.1:5000>. This command uses Flask’s development server and
is for local development only. Do not expose it to untrusted networks.

## Production deployment status

The repository includes a Render Blueprint in `render.yaml`, pinned to Python
3.13.5, and Gunicorn as a production WSGI server dependency. Render's build command is
`pip install -r requirements.txt`; its production start command is:

```sh
gunicorn app:app --bind 0.0.0.0:$PORT --workers 2 --threads 4 --timeout 120
```

The Blueprint disables automatic deploys, generates the Flask secret, and
requires the database URL and demo account values to be entered as unsynced
secrets. It does not provision a database or run migrations automatically.
There is no application health-check endpoint in this revision, so the
Blueprint does not configure an HTTP health path. `python app.py` remains for
local development only. Apply the migrations through revision
`0005_login_attempt_reservations` before serving traffic. The Blueprint leaves
`SECUREWATCH_TRUSTED_PROXY_HOPS` for explicit operator configuration; the
service will not start in production until a verified count is supplied.

For Render, provision a PostgreSQL database separately and configure
`DATABASE_URL` with its internal connection URL. Set
`SECUREWATCH_DEMO_USERNAME` and `SECUREWATCH_DEMO_PASSWORD_HASH`; the hash can
be generated with the interactive command above. The app supports one shared
configured account, not administrator roles or account management. Before
serving traffic, run `alembic -c alembic.ini upgrade head` against the new
deployment database using the approved deployment environment. Do not point
that command at a production database until PostgreSQL compatibility has been
verified and the migration plan has been reviewed.

SQLite is the verified local database backend. PostgreSQL configuration and
dialect-specific migrations are present, but no live PostgreSQL integration
test has been performed. PostgreSQL is therefore a deployment blocker until
the optional live integration suite passes against an explicitly configured
disposable database. Offline SQL generation is not runtime verification.

## Schema management

For a fresh database, use `alembic -c alembic.ini upgrade head`. For an existing
installation, follow the backup, baseline preflight, duplicate-alert preflight,
and explicit stamping procedure in [migrations/README.md](migrations/README.md).
Never stamp an existing database based only on table names or application
startup. Alembic migrations do not run automatically.

## Timestamps and detection limits

New event timestamps must be ISO 8601 with `Z` or an explicit UTC offset.
SecureWatch compares aware timestamps as UTC instants and preserves supplied
text. New naive event timestamps are rejected. Historical naive timestamps
remain unchanged and are skipped by time-window detections because their
instants are unknown. Timeline display applies deterministic ordering to naive
and aware values; it does not claim they are chronologically comparable.

Application-generated workflow timestamps use UTC ISO text with six fractional
digits and a trailing `Z`. Database defaults use the same canonical text shape;
SQLite’s built-in clock provides millisecond precision, padded to six digits.
Existing timestamp values are not rewritten by revision 0003.

Detections are rule-based examples, not a validated threat-detection product.
Accuracy against real enterprise telemetry, production-scale performance,
multi-user operation, and long-duration monitoring have not been established.

## Tests

Run the automated regression suite from the repository root with the project
virtual environment active:

```sh
python -m unittest discover -s tests -v
```

SQLite write tests use isolated temporary databases. The optional live
PostgreSQL test runs only when `SECUREWATCH_TEST_POSTGRESQL_URL` explicitly
points to a disposable database whose name begins with `securewatch_test_`.
No ordinary `DATABASE_URL` is used by that test. A skipped PostgreSQL test is
not live integration verification.

## Project contents

- `app.py`, `config.py` — Flask entry point and runtime settings.
- `database/` — SQLAlchemy database engine and table metadata; no database file
  is tracked or included.
- `modules/` — authentication, import, detection, incident, investigation,
  assessment, and timestamp logic.
- `migrations/` — frozen baseline and subsequent Alembic revisions.
- `templates/`, `static/` — Jinja pages and CSS.
- `data/sample_logs/` — synthetic JSONL fixtures.
- `scripts/` — read-only database preflight and local maintenance utility.
- `tests/` — automated regression and optional live PostgreSQL tests.
- `evidence/`, `SecureWatch_Technical_Project_Report.pdf` — demonstration
  artifacts; review them for publication suitability before redistribution.

### Demo database reset utility

`scripts/reset_demo_db.py` is destructive: it replaces
`database/securewatch.db` with `database/securewatch-demo-seed.db` after saving
a timestamped backup under `backups/`. It requires both files to exist, and
the seed must pass SQLite integrity and foreign-key checks. The ignored seed
file is not included in a clean clone, so this command is not usable there.
Do not use it on installation or user data. If an explicitly approved
disposable demo database is prepared, first verify both paths and the backup,
then invoke the script only from a separate disposable copy of the project
where the two fixed database paths resolve to disposable files. Do not invoke
it from the development checkout because its paths are fixed. The utility was
not run as part of this work.
