import hmac
import os
import re
import secrets
import sqlite3
import time
from functools import wraps

from dotenv import load_dotenv
from flask import (
    Flask,
    abort,
    flash,
    g,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from werkzeug.security import check_password_hash, generate_password_hash

# Load environment variables from .env if present
load_dotenv()

app = Flask(__name__, instance_relative_config=True)

# Ensure the instance/ directory exists for the local SQLite database
os.makedirs(app.instance_path, exist_ok=True)

# Secret key configuration: use environment variable, or generate a random key for dev
is_production = os.environ.get("FLASK_ENV") == "production"
secret_key = os.environ.get("FLASK_SECRET_KEY")
if not secret_key:
    if is_production:
        raise RuntimeError("FLASK_SECRET_KEY must be set in production.")
    secret_key = secrets.token_hex(32)

app.config.update(
    SECRET_KEY=secret_key,
    DATABASE=os.path.join(app.instance_path, "users.db"),
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=is_production,
)

# Simple in-memory login abuse protection (rate limiting)
# Tracks failed login timestamps per (ip, identifier)
FAILED_LOGIN_ATTEMPTS: dict[tuple[str, str], list[float]] = {}
MAX_LOGIN_ATTEMPTS = 5
LOCKOUT_WINDOW_SECONDS = 300  # 5 minutes

USERNAME_RE = re.compile(r"^[A-Za-z0-9_-]{3,30}$")
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


# ---------------------------------------------------------------------------
# Database helpers
# ---------------------------------------------------------------------------

def get_db() -> sqlite3.Connection:
    """Open a per-request SQLite connection with Row factory."""
    if "db" not in g:
        g.db = sqlite3.connect(app.config["DATABASE"])
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(exception: BaseException | None = None) -> None:
    """Close the database connection at the end of the request."""
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db() -> None:
    """Create the users table if it does not already exist."""
    db = sqlite3.connect(app.config["DATABASE"])
    db.execute(
        """
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL UNIQUE,
            email TEXT NOT NULL UNIQUE,
            password_hash TEXT NOT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
        """
    )
    db.commit()
    db.close()


# ---------------------------------------------------------------------------
# Security helpers (CSRF, Auth, Rate Limiting, Validation)
# ---------------------------------------------------------------------------

def get_csrf_token() -> str:
    """Return the session's CSRF token, creating one if needed."""
    if "csrf_token" not in session:
        session["csrf_token"] = secrets.token_hex(32)
    return session["csrf_token"]


@app.context_processor
def inject_csrf_token() -> dict[str, str]:
    """Make csrf_token() available in all Jinja2 templates."""
    return {"csrf_token": get_csrf_token()}


def validate_csrf() -> None:
    """Verify the submitted CSRF token matches the session token."""
    submitted = request.form.get("csrf_token", "")
    expected = session.get("csrf_token", "")
    if not submitted or not expected or not hmac.compare_digest(submitted, expected):
        abort(400, description="Invalid or missing CSRF token.")


def login_required(view):
    """Decorator to protect routes that require an authenticated user."""
    @wraps(view)
    def wrapped_view(*args, **kwargs):
        if "user_id" not in session:
            flash("Please log in to access the dashboard.", "warning")
            return redirect(url_for("login"))
        return view(*args, **kwargs)

    return wrapped_view


def _prune_attempts(key: tuple[str, str], now: float) -> list[float]:
    attempts = [t for t in FAILED_LOGIN_ATTEMPTS.get(key, []) if now - t < LOCKOUT_WINDOW_SECONDS]
    if attempts:
        FAILED_LOGIN_ATTEMPTS[key] = attempts
    else:
        FAILED_LOGIN_ATTEMPTS.pop(key, None)
    return attempts


def is_rate_limited(ip: str, identifier: str) -> tuple[bool, int]:
    """Check if (ip, identifier) has exceeded MAX_LOGIN_ATTEMPTS."""
    now = time.time()
    attempts = _prune_attempts((ip, identifier), now)
    if len(attempts) >= MAX_LOGIN_ATTEMPTS:
        retry_after = int(LOCKOUT_WINDOW_SECONDS - (now - attempts[0]))
        return True, max(retry_after, 1)
    return False, 0


def record_failed_login(ip: str, identifier: str) -> None:
    now = time.time()
    key = (ip, identifier)
    attempts = _prune_attempts(key, now)
    attempts.append(now)
    FAILED_LOGIN_ATTEMPTS[key] = attempts


def clear_failed_logins(ip: str, identifier: str) -> None:
    FAILED_LOGIN_ATTEMPTS.pop((ip, identifier), None)


def validate_registration(
    username: str, email: str, password: str, confirm_password: str
) -> list[str]:
    """Validate registration form inputs on the server."""
    errors: list[str] = []
    if not USERNAME_RE.match(username):
        errors.append(
            "Username must be 3-30 characters and contain only letters, numbers, underscores, or hyphens."
        )
    if not EMAIL_RE.match(email):
        errors.append("Please enter a valid email address.")
    if len(password) < 8:
        errors.append("Password must be at least 8 characters long.")
    elif not any(c.isalpha() for c in password) or not any(c.isdigit() for c in password):
        errors.append("Password must include at least one letter and one number.")
    if password != confirm_password:
        errors.append("Passwords do not match.")
    return errors


# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------

@app.route("/")
def index():
    if "user_id" in session:
        return redirect(url_for("dashboard"))
    return redirect(url_for("login"))


@app.route("/register", methods=["GET", "POST"])
def register():
    if "user_id" in session:
        return redirect(url_for("dashboard"))

    if request.method == "POST":
        validate_csrf()

        username = request.form.get("username", "").strip()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        confirm_password = request.form.get("confirm_password", "")

        errors = validate_registration(username, email, password, confirm_password)
        if errors:
            for err in errors:
                flash(err, "danger")
            return render_template("register.html", username=username, email=email), 400

        db = get_db()
        existing = db.execute(
            "SELECT id, username, email FROM users WHERE LOWER(username) = LOWER(?) OR email = ?",
            (username, email),
        ).fetchone()

        if existing:
            if existing["username"].lower() == username.lower():
                flash("That username is already taken. Please choose another.", "danger")
            else:
                flash("An account with that email address already exists.", "danger")
            return render_template("register.html", username=username, email=email), 409

        password_hash = generate_password_hash(password)
        db.execute(
            "INSERT INTO users (username, email, password_hash) VALUES (?, ?, ?)",
            (username, email, password_hash),
        )
        db.commit()

        flash("Registration successful! You can now log in.", "success")
        return redirect(url_for("login"))

    return render_template("register.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if "user_id" in session:
        return redirect(url_for("dashboard"))

    if request.method == "POST":
        validate_csrf()

        identifier = request.form.get("identifier", "").strip()
        password = request.form.get("password", "")
        client_ip = request.remote_addr or "unknown"
        norm_id = identifier.lower()

        limited, retry_after = is_rate_limited(client_ip, norm_id)
        if limited:
            flash(
                f"Too many failed login attempts. Please try again in {retry_after} seconds.",
                "danger",
            )
            return render_template("login.html", identifier=identifier), 429

        if not identifier or not password:
            flash("Please enter both your username/email and password.", "danger")
            return render_template("login.html", identifier=identifier), 400

        db = get_db()
        user = db.execute(
            "SELECT id, username, email, password_hash FROM users WHERE LOWER(username) = LOWER(?) OR email = ?",
            (identifier, norm_id),
        ).fetchone()

        if user is None or not check_password_hash(user["password_hash"], password):
            record_failed_login(client_ip, norm_id)
            flash("Invalid username/email or password.", "danger")
            return render_template("login.html", identifier=identifier), 401

        clear_failed_logins(client_ip, norm_id)

        # Regenerate session state on login
        session.clear()
        session["user_id"] = user["id"]
        session["username"] = user["username"]
        get_csrf_token()

        flash(f"Welcome back, {user['username']}!", "success")
        return redirect(url_for("dashboard"))

    return render_template("login.html")


@app.route("/dashboard")
@login_required
def dashboard():
    db = get_db()
    user = db.execute(
        "SELECT id, username, email, created_at FROM users WHERE id = ?",
        (session["user_id"],),
    ).fetchone()

    if user is None:
        session.clear()
        flash("Your session is no longer valid. Please log in again.", "warning")
        return redirect(url_for("login"))

    return render_template("dashboard.html", user=user)


@app.route("/logout", methods=["POST"])
@login_required
def logout():
    validate_csrf()
    session.clear()
    flash("You have been logged out securely.", "info")
    return redirect(url_for("login"))


# Initialize the database on startup
init_db()

if __name__ == "__main__":
    app.run(debug=not is_production)
