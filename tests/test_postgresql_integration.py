"""Optional live PostgreSQL smoke suite, isolated in a test-owned schema.

Set SECUREWATCH_TEST_POSTGRESQL_URL to opt in. The target database name must
start with ``securewatch_test_``. No ordinary DATABASE_URL is consulted.
"""

import os
import subprocess
import sys
import unittest
import uuid
from pathlib import Path

from sqlalchemy import create_engine, inspect, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.engine import make_url


PROJECT_ROOT = Path(__file__).resolve().parents[1]
TEST_URL = os.environ.get("SECUREWATCH_TEST_POSTGRESQL_URL", "").strip()


def _validated_url():
    if not TEST_URL:
        return None
    url = make_url(TEST_URL)
    if url.drivername in ("postgres", "postgresql"):
        url = url.set(drivername="postgresql+psycopg")
    if url.drivername != "postgresql+psycopg":
        raise AssertionError("SECUREWATCH_TEST_POSTGRESQL_URL must use PostgreSQL/Psycopg")
    if not (url.database or "").startswith("securewatch_test_"):
        raise AssertionError(
            "Refusing PostgreSQL target: database name must start with securewatch_test_"
        )
    return url


class PostgreSQLLiveIntegrationTests(unittest.TestCase):
    @unittest.skipUnless(TEST_URL, "no explicit disposable PostgreSQL test URL configured")
    def test_migration_and_representative_workflows_in_owned_schema(self):
        base_url = _validated_url()
        schema_name = "sw_regression_" + uuid.uuid4().hex
        admin_url = base_url.set(query={
            key: value for key, value in base_url.query.items() if key != "options"
        })
        admin_engine = create_engine(admin_url, pool_pre_ping=True)
        schema_created = False
        try:
            with admin_engine.begin() as connection:
                connection.execute(text(f'CREATE SCHEMA "{schema_name}"'))
            schema_created = True

            isolated_url = base_url.set(query={
                **dict(base_url.query),
                "options": f"-csearch_path={schema_name}",
            })
            environment = os.environ.copy()
            environment["DATABASE_URL"] = isolated_url.render_as_string(hide_password=False)
            environment.pop("SECUREWATCH_SQLITE_PATH", None)
            environment["SECUREWATCH_SECRET_KEY"] = "postgres-regression-test-only"
            environment["SECUREWATCH_ENV"] = "test"
            environment["SECUREWATCH_DATABASE_SSLMODE"] = "disable"
            script = r"""
from alembic import command
from alembic.config import Config
from sqlalchemy import insert, inspect, select, text
from sqlalchemy.exc import IntegrityError
from database.db import get_connection, get_engine, dispose_engine
from database.models import (alerts, alert_evidence, incident_alerts,
    incident_investigations, incident_notes, incidents, log_imports,
    login_rate_limits, login_rate_limit_reservations, security_events)
from modules.log_processor import LogProcessor
from modules.detection_engine import DetectionEngine
from modules.incident_manager import IncidentManager
from modules.incident_investigation import IncidentInvestigation
import modules.detection_engine as detection_module
import modules.auth as auth_module
from flask import Flask
from werkzeug.security import generate_password_hash
from queue import Queue
from threading import Event
import threading
from concurrent.futures import ThreadPoolExecutor

command.upgrade(Config('alembic.ini'), 'head')
inspector = inspect(get_engine())
assert 'login_rate_limits' in inspector.get_table_names()
assert 'login_rate_limit_reservations' in inspector.get_table_names()
alert_indexes = {item['name']: item for item in inspector.get_indexes('alerts')}
assert alert_indexes['uq_alerts_event_id_rule_name']['unique']
assert alert_indexes['uq_alerts_event_id_rule_name']['column_names'] == ['event_id', 'rule_name']
assert len(inspector.get_foreign_keys('incident_alerts')) == 2
assert inspector.get_unique_constraints('log_imports')
assert inspector.get_check_constraints('incident_investigations')

# Verify admission is shared across app instances and PostgreSQL connections.
test_password = 'correct horse battery staple'
test_hash = generate_password_hash(test_password, method='pbkdf2:sha256:1000000')
def make_login_app(name):
    candidate = Flask(name)
    candidate.secret_key = 'postgres-throttle-integration-secret'
    candidate.config.update(
        TESTING=True, AUTH_ENABLED=True, DEMO_USERNAME='analyst',
        DEMO_PASSWORD_HASH=test_hash, WTF_CSRF_ENABLED=False,
    )
    candidate.register_blueprint(auth_module.auth_bp)
    candidate.add_url_rule('/', 'home', lambda: 'home')
    return candidate
login_app_one = make_login_app('postgres-login-one')
login_app_two = make_login_app('postgres-login-two')
entered_hash = Queue()
release_hash = Event()
hash_calls = []
def paused_bad_hash(_stored_hash, _password):
    hash_calls.append(True)
    entered_hash.put(True)
    if not release_hash.wait(timeout=15):
        raise TimeoutError('PostgreSQL throttle test did not release hash')
    return False
original_check_hash = auth_module.check_password_hash
auth_module.check_password_hash = paused_bad_hash
def post_login(candidate, password='wrong'):
    with candidate.test_client() as client:
        return client.post('/login', data={'username': 'analyst', 'password': password})
try:
    with ThreadPoolExecutor(max_workers=5) as pool:
        futures = [
            pool.submit(post_login, login_app_one if i % 2 else login_app_two)
            for i in range(5)
        ]
        for _ in range(5):
            entered_hash.get(timeout=15)
        sixth = post_login(login_app_two, test_password)
        assert sixth.status_code == 200
        assert len(hash_calls) == 5
        release_hash.set()
        responses = [future.result(timeout=20) for future in futures]
finally:
    release_hash.set()
    auth_module.check_password_hash = original_check_hash
assert all(response.status_code == 200 for response in responses)
connection = get_connection()
try:
    state = connection.execute(select(login_rate_limits)).mappings().one()
    assert state['failed_attempts'] == 5, state
    assert state['cooldown_until'] is not None
    assert connection.execute(select(login_rate_limit_reservations)).all() == []
    connection.execute(text(
        "UPDATE login_rate_limits SET cooldown_until='2000-01-01T00:00:00.000000Z'"
    ))
    connection.commit()
finally:
    connection.close()
assert post_login(login_app_two, test_password).status_code == 302
connection = get_connection()
try:
    state = connection.execute(select(login_rate_limits)).mappings().one()
    assert state['failed_attempts'] == 0
    assert state['cooldown_until'] is None
finally:
    connection.close()

connection = get_connection()
try:
    with connection.begin():
        connection.exec_driver_sql("SET TIME ZONE 'Pacific/Honolulu'")
        default_event = connection.execute(insert(security_events).values(
            source='direct SQL default test', event_timestamp='2025-01-01T00:00:00Z',
            event_type='other',
        ).returning(security_events.c.id)).scalar_one()
        default_incident = connection.execute(insert(incidents).values(
            title='Timestamp defaults', severity='Low',
        ).returning(incidents.c.id)).scalar_one()
        default_alert = connection.execute(insert(alerts).values(
            event_id=default_event, rule_name='default-test', title='Default test', severity='Low',
        ).returning(alerts.c.id)).scalar_one()
        connection.execute(insert(incident_alerts).values(
            incident_id=default_incident, alert_id=default_alert,
        ))
        connection.execute(insert(incident_notes).values(
            incident_id=default_incident, note='default test note',
        ))
        connection.execute(insert(alert_evidence).values(
            alert_id=default_alert, event_id=default_event,
        ))
        connection.execute(insert(log_imports).values(
            filename='default.jsonl', file_hash='pg-default-test-hash',
            source='fixture', status='completed',
        ))
        connection.execute(insert(incident_investigations).values(
            incident_id=default_incident,
        ))
        defaults = connection.execute(text('''
            SELECT se.created_at, a.created_at, i.opened_at, ia.linked_at,
                   n.created_at, ae.linked_at, li.imported_at,
                   ii.created_at, ii.updated_at
            FROM security_events se
            JOIN alerts a ON a.event_id = se.id
            JOIN incidents i ON i.id = :incident_id
            JOIN incident_alerts ia ON ia.incident_id = i.id AND ia.alert_id = a.id
            JOIN incident_notes n ON n.incident_id = i.id
            JOIN alert_evidence ae ON ae.alert_id = a.id AND ae.event_id = se.id
            JOIN log_imports li ON li.file_hash = 'pg-default-test-hash'
            JOIN incident_investigations ii ON ii.incident_id = i.id
            WHERE se.id = :event_id AND a.id = :alert_id
        '''), {'incident_id': default_incident, 'event_id': default_event,
               'alert_id': default_alert}).one()
        import re
        for value in defaults:
            assert re.fullmatch(r'\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{6}Z', value), value
        try:
            with connection.begin_nested():
                connection.execute(insert(alerts).values(
                    event_id=default_event, rule_name='default-test',
                    title='duplicate', severity='Low',
                ))
        except IntegrityError:
            duplicate_rejected = True
        else:
            duplicate_rejected = False
        assert duplicate_rejected
        connection.execute(insert(alerts).values(
            event_id=None, rule_name='nullable-test', title='Null A', severity='Low',
        ))
        connection.execute(insert(alerts).values(
            event_id=None, rule_name='nullable-test', title='Null B', severity='Low',
        ))
finally:
    connection.close()

# Conflict-safe direct alert creation reuses the existing identity and evidence.
engine = DetectionEngine()
reused_id = engine.generate_alert(
    default_event, 'default-test', 'Changed title', 'reused', 'Low',
)
assert reused_id == default_alert
connection = get_connection()
try:
    assert connection.execute(text('SELECT COUNT(*) FROM alerts WHERE event_id=:event AND rule_name=:rule'),
        {'event': default_event, 'rule': 'default-test'}).scalar_one() == 1
    assert connection.execute(text('SELECT COUNT(*) FROM alert_evidence WHERE alert_id=:id'),
        {'id': default_alert}).scalar_one() == 1
    assert connection.execute(text('SELECT COUNT(*) FROM incident_alerts WHERE incident_id=:incident AND alert_id=:alert'),
        {'incident': default_incident, 'alert': default_alert}).scalar_one() == 1
finally:
    connection.close()

# A failure after the alert's first evidence insert rolls back the direct call.
try:
    engine.generate_alert(
        default_event, 'pg-rollback-rule', 'Rollback', 'test', 'Low',
        [default_event, -987654],
    )
except IntegrityError:
    pass
else:
    raise AssertionError('direct alert/evidence operation did not fail')
connection = get_connection()
try:
    assert connection.execute(text("SELECT COUNT(*) FROM alerts WHERE rule_name='pg-rollback-rule'")).scalar_one() == 0
finally:
    connection.close()

# Synchronize two workers at the actual alert INSERT to exercise ON CONFLICT.
connection = get_connection()
try:
    with connection.begin():
        race_event = connection.execute(insert(security_events).values(
            source='concurrency fixture', event_timestamp='2025-01-01T00:30:00Z',
            event_type='other',
        ).returning(security_events.c.id)).scalar_one()
finally:
    connection.close()
barrier = threading.Barrier(2)
original_get_connection = detection_module.get_connection
outcomes = []
class SynchronizedConnection:
    def __init__(self, wrapped):
        self.wrapped = wrapped
        self.dialect = wrapped.dialect
    def execute(self, statement, *args, **kwargs):
        rendered = str(statement)
        if 'INSERT INTO alerts' in rendered and 'ON CONFLICT' in rendered:
            barrier.wait(timeout=15)
        return self.wrapped.execute(statement, *args, **kwargs)
    def begin(self):
        return self.wrapped.begin()
    def close(self):
        return self.wrapped.close()
def synchronized_connection():
    return SynchronizedConnection(original_get_connection())
detection_module.get_connection = synchronized_connection
def concurrent_alert():
    return DetectionEngine().generate_alert(
        race_event, 'pg-race-rule', 'Concurrent', 'test', 'Low',
    )
try:
    with ThreadPoolExecutor(max_workers=2) as pool:
        outcomes = [future.result(timeout=30) for future in [
            pool.submit(concurrent_alert), pool.submit(concurrent_alert),
        ]]
finally:
    detection_module.get_connection = original_get_connection
assert outcomes[0] == outcomes[1], outcomes
connection = get_connection()
try:
    assert connection.execute(text("SELECT COUNT(*) FROM alerts WHERE event_id=:event AND rule_name='pg-race-rule'"),
        {'event': race_event}).scalar_one() == 1
    assert connection.execute(text("SELECT COUNT(*) FROM alert_evidence WHERE alert_id=:id"),
        {'id': outcomes[0]}).scalar_one() == 1
finally:
    connection.close()

content = b'{"timestamp":"2025-01-01T00:00:00Z","event_type":"login_failed","username":"u","hostname":"h"}\n'
assert LogProcessor().process_content(content, 'live.jsonl')['saved'] == 1
for minute in (1, 2):
    content = ('{"timestamp":"2025-01-01T00:0' + str(minute) + ':00Z","event_type":"login_failed","username":"u","hostname":"h"}\n').encode()
    assert LogProcessor().process_content(content, f'live-{minute}.jsonl')['saved'] == 1
for name, timestamp, event_type in (
    ('privilege', '2025-01-01T00:03:00Z', 'privilege_change'),
    ('service', '2025-01-01T00:04:00Z', 'service_started'),
):
    content = ('{"timestamp":"' + timestamp + '","event_type":"' + event_type +
        '","username":"u","hostname":"h","severity":"High","description":"fixture"}\n').encode()
    assert LogProcessor().process_content(content, f'live-{name}.jsonl')['saved'] == 1

# Inject failure after one alert operation and verify the run transaction rolls back.
def persisted_state():
    c = get_connection()
    try:
        return (
            [tuple(row) for row in c.execute(select(alerts).order_by(alerts.c.id)).all()],
            [tuple(row) for row in c.execute(select(alert_evidence).order_by(alert_evidence.c.alert_id, alert_evidence.c.event_id)).all()],
            [tuple(row) for row in c.execute(select(incident_alerts).order_by(incident_alerts.c.incident_id, incident_alerts.c.alert_id)).all()],
        )
    finally:
        c.close()
state_before_failed_run = persisted_state()
original_generate = DetectionEngine._generate_alert
calls = {'count': 0}
def fail_second_alert(self, connection, *args, **kwargs):
    calls['count'] += 1
    if calls['count'] == 2:
        raise RuntimeError('injected PostgreSQL detection failure')
    return original_generate(self, connection, *args, **kwargs)
DetectionEngine._generate_alert = fail_second_alert
try:
    try:
        DetectionEngine().run_all_detections()
    except RuntimeError as error:
        assert 'injected PostgreSQL detection failure' in str(error)
    else:
        raise AssertionError('detection failure injection did not fail')
finally:
    DetectionEngine._generate_alert = original_generate
assert calls['count'] >= 2, calls
assert persisted_state() == state_before_failed_run

result = DetectionEngine().run_all_detections()
assert result['new_alerts_generated'] == 3, result
repeated = DetectionEngine().run_all_detections()
assert repeated['new_alerts_generated'] == 0, repeated
connection = get_connection()
try:
    alert_id = connection.execute(select(alerts.c.id).where(
        alerts.c.rule_name == 'repeated_failed_login_detection'
    )).scalar_one()
    event_id = connection.execute(select(security_events.c.id).order_by(security_events.c.id.desc())).scalar_one()
finally:
    connection.close()
manager = IncidentManager()
incident_id = manager.create_incident('PostgreSQL integration', 'Low', 'Disposable schema')
assert manager.link_alert_to_incident(incident_id, alert_id)
workflow = IncidentInvestigation()
workflow.save_draft(incident_id, {'analyst_name':'Analyst'})
assert workflow.get_worksheet(incident_id)['review_status'] == 'Draft'
connection = get_connection()
try:
    assert connection.execute(text('SELECT COUNT(*) FROM incident_alerts')).scalar_one() == 2
    assert connection.execute(text('SELECT COUNT(*) FROM alert_evidence')).scalar_one() >= 7
finally:
    connection.close()
dispose_engine()
"""
            result = subprocess.run(
                [sys.executable, "-c", script],
                cwd=PROJECT_ROOT,
                env=environment,
                capture_output=True,
                text=True,
                check=False,
                timeout=120,
            )
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        finally:
            if schema_created:
                with admin_engine.begin() as connection:
                    connection.execute(text(f'DROP SCHEMA "{schema_name}" CASCADE'))
            admin_engine.dispose()


if __name__ == "__main__":
    unittest.main()
