import hmac
from datetime import timedelta
from urllib.parse import urlsplit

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


auth_bp = Blueprint("auth", __name__)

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

        username_valid = (
            bool(expected_username)
            and hmac.compare_digest(
                submitted_username,
                expected_username,
            )
        )

        password_valid = (
            bool(password_hash)
            and check_password_hash(
                password_hash,
                submitted_password,
            )
        )

        if username_valid and password_valid:
            session.clear()
            session.permanent = True
            session["authenticated"] = True

            destination = request.args.get("next")

            if is_safe_redirect(destination):
                return redirect(destination)

            return redirect(url_for("home"))

        flash("Invalid username or password.", "error")

    return render_template("login.html")


@auth_bp.route("/logout", methods=["POST"])
def logout():
    session.clear()
    flash("You have been logged out.", "success")
    return redirect(url_for("auth.login"))
