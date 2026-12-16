import hmac
from datetime import datetime, timedelta, timezone
from contextlib import contextmanager
from urllib.parse import urlsplit
from uuid import uuid4

from flask import (
    Blueprint,
    current_app,
    flash,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from werkzeug.security import check_password_hash
from sqlalchemy import delete, func, select, update
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.dialects.sqlite import insert as sqlite_insert

from database.db import get_engine
from database.models import login_rate_limit_reservations, login_rate_limits
from modules.timestamps import utc_timestamp_text


auth_bp = Blueprint("auth", __name__)
LOGIN_FAILURE_LIMIT = 5
LOGIN_WINDOW = timedelta(minutes=15)
LOGIN_COOLDOWN = timedelta(minutes=1)
# Render's configured Gunicorn worker timeout is 120 seconds. Reservations
# outlive that timeout so a killed worker cannot immediately free an admission.
LOGIN_RESERVATION_LIFETIME = timedelta(seconds=180)

PUBLIC_ENDPOINTS = {
    "auth.login",
    "auth.logout",
    "static",
}


def is_safe_redirect(target):
    """Allow only relative URLs on this application."""
    if not target:
        return False

    parsed = urlsplit(target)

    return (
        not parsed.scheme
        and not parsed.netloc
        and target.startswith("/")
        and not target.startswith("//")
    )


def _login_client_key():
    """Return a keyed, non-reversible identifier for the source IP."""
    source = request.remote_addr or "unknown"
    return hmac.new(
        current_app.secret_key.encode("utf-8"),
        source.encode("utf-8"),
        "sha256",
    ).hexdigest()


def _timestamp_after(value, duration):
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    return (parsed + duration).isoformat(timespec="microseconds").replace(
        "+00:00", "Z"
    )


@contextmanager
def _login_state_transaction(engine):
    """Use a brief cross-connection write lock for admission/state changes.

    SQLite's BEGIN IMMEDIATE serializes the short reservation transaction.
    PostgreSQL uses row-level FOR UPDATE locking on the per-client state row.
    Password hashing is always performed after this transaction closes.
    """
    connection = engine.connect()
    try:
        if engine.dialect.name == "sqlite":
            connection.exec_driver_sql("BEGIN IMMEDIATE")
        else:
            connection.begin()
        yield connection
        connection.commit()
    except BaseException:
        connection.rollback()
        raise
    finally:
        connection.close()


def _ensure_login_state(connection, engine, client_key, now):
    insert = pg_insert if engine.dialect.name == "postgresql" else sqlite_insert
    connection.execute(
        insert(login_rate_limits)
        .values(
            client_key=client_key,
            window_started_at=now,
            failed_attempts=0,
            cooldown_until=None,
        )
        .on_conflict_do_nothing(index_elements=[login_rate_limits.c.client_key])
    )
    return connection.execute(
        select(login_rate_limits)
        .where(login_rate_limits.c.client_key == client_key)
        .with_for_update()
    ).mappings().one()


def _reserve_login_attempt(client_key):
    """Atomically reserve one of five verification slots for this client."""
    engine = get_engine()
    now = utc_timestamp_text()
    reservation_id = uuid4().hex
    reservation_table = login_rate_limit_reservations
    reset_before = _timestamp_after(now, -LOGIN_WINDOW)

    with _login_state_transaction(engine) as connection:
        connection.execute(
            delete(reservation_table).where(
                reservation_table.c.client_key == client_key,
                reservation_table.c.expires_at <= now,
            )
        )
        state = _ensure_login_state(connection, engine, client_key, now)
        cooldown_until = state["cooldown_until"]
        if cooldown_until is not None and cooldown_until > now:
            return None

        reset_window = (
            state["window_started_at"] <= reset_before
            or (cooldown_until is not None and cooldown_until <= now)
        )
        if reset_window:
            connection.execute(
                update(login_rate_limits)
                .where(login_rate_limits.c.client_key == client_key)
                .values(
                    window_started_at=now,
                    failed_attempts=0,
                    cooldown_until=None,
                )
            )
            # Outstanding verifications retain their reservations and move
            # into the new window, so a boundary cannot create extra slots.
            connection.execute(
                update(reservation_table)
                .where(reservation_table.c.client_key == client_key)
                .values(window_started_at=now)
            )
            state_window = now
            failed_attempts = 0
        else:
            state_window = state["window_started_at"]
            failed_attempts = state["failed_attempts"]

        in_flight = connection.execute(
            select(func.count())
            .select_from(reservation_table)
            .where(reservation_table.c.client_key == client_key)
        ).scalar_one()
        if failed_attempts + in_flight >= LOGIN_FAILURE_LIMIT:
            return None

        expires_at = _timestamp_after(now, LOGIN_RESERVATION_LIFETIME)
        connection.execute(
            reservation_table.insert().values(
                reservation_id=reservation_id,
                client_key=client_key,
                window_started_at=state_window,
                expires_at=expires_at,
            )
        )

    return {"reservation_id": reservation_id, "client_key": client_key}


def _finish_login_attempt(reservation, *, succeeded):
    """Release an admission and atomically update its failure state."""
    if reservation is None:
        return

    engine = get_engine()
    now = utc_timestamp_text()
    client_key = reservation["client_key"]
    reservation_id = reservation["reservation_id"]
    reservation_table = login_rate_limit_reservations

    with _login_state_transaction(engine) as connection:
        state = _ensure_login_state(connection, engine, client_key, now)
        live_reservation = connection.execute(
            select(reservation_table.c.window_started_at)
            .where(reservation_table.c.reservation_id == reservation_id)
            .with_for_update()
        ).scalar_one_or_none()
        connection.execute(
            delete(reservation_table).where(
                reservation_table.c.reservation_id == reservation_id
            )
        )

        if succeeded:
            connection.execute(
                update(login_rate_limits)
                .where(login_rate_limits.c.client_key == client_key)
                .values(
                    window_started_at=now,
                    failed_attempts=0,
                    cooldown_until=None,
                )
            )
            # Other in-flight attempts remain reserved and count in the fresh
            # window instead of being deleted by this successful login.
            connection.execute(
                update(reservation_table)
                .where(reservation_table.c.client_key == client_key)
                .values(window_started_at=now)
            )
            return

        # A reservation can have expired only after the configured request
        # lease. If a successful login reset the window meanwhile, its current
        # token is read from the reservation row above and will match the new
        # window because success rebases all remaining reservations.
        reservation_window = live_reservation
        if reservation_window is None:
            reservation_window = reservation["window_started_at"]

        state_window = state["window_started_at"]
        if reservation_window != state_window:
            return

        reset_before = _timestamp_after(now, -LOGIN_WINDOW)
        if state_window <= reset_before:
            failures = 1
            state_window = now
        else:
            failures = state["failed_attempts"] + 1

        cooldown_until = (
            _timestamp_after(now, LOGIN_COOLDOWN)
            if failures >= LOGIN_FAILURE_LIMIT
            else None
        )
        connection.execute(
            update(login_rate_limits)
            .where(login_rate_limits.c.client_key == client_key)
            .values(
                window_started_at=state_window,
                failed_attempts=failures,
                cooldown_until=cooldown_until,
            )
        )


@auth_bp.before_app_request
def require_authentication():
    """Protect application routes unless explicitly public."""

    if not current_app.config.get("AUTH_ENABLED", False):
        return None

    if request.endpoint in PUBLIC_ENDPOINTS:
        return None

    if session.get("authenticated") is True:
        return None

    return redirect(
        url_for("auth.login", next=request.full_path)
    )


@auth_bp.route("/login", methods=["GET", "POST"])
def login():
    if not current_app.config.get("AUTH_ENABLED", False):
        return redirect(url_for("home"))

    if session.get("authenticated") is True:
        return redirect(url_for("home"))

    if request.method == "POST":
        submitted_username = request.form.get("username", "")
        submitted_password = request.form.get("password", "")

        expected_username = current_app.config.get("DEMO_USERNAME", "")
        password_hash = current_app.config.get("DEMO_PASSWORD_HASH", "")
        client_key = _login_client_key()
        reservation = _reserve_login_attempt(client_key)

        if reservation is None:
            flash("Invalid username or password.", "error")
            return render_template("login.html")

        username_valid = (
            bool(expected_username)
            and hmac.compare_digest(
                submitted_username,
                expected_username,
            )
        )

        try:
            password_valid = (
                bool(password_hash)
                and check_password_hash(password_hash, submitted_password)
            )
        except Exception:
            # A malformed non-production hash still consumes and releases its
            # admission as a failed attempt; production rejects it at startup.
            password_valid = False

        if username_valid and password_valid:
            _finish_login_attempt(reservation, succeeded=True)
            session.clear()
            session.permanent = True
            session["authenticated"] = True

            destination = request.args.get("next")

            if is_safe_redirect(destination):
                return redirect(destination)

            return redirect(url_for("home"))

        _finish_login_attempt(reservation, succeeded=False)
        flash("Invalid username or password.", "error")

    return render_template("login.html")


@auth_bp.route("/logout", methods=["POST"])
def logout():
    session.clear()
    flash("You have been logged out.", "success")
    return redirect(url_for("auth.login"))
