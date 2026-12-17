import re
import sqlite3
import tempfile
from pathlib import Path

import pytest

import app as flask_app


@pytest.fixture()
def client():
    with tempfile.TemporaryDirectory() as tmpdir:
        db_path = Path(tmpdir) / "test_users.db"
        flask_app.app.config.update(
            TESTING=True,
            DATABASE=str(db_path),
        )
        flask_app.FAILED_LOGIN_ATTEMPTS.clear()
        flask_app.init_db()

        with flask_app.app.test_client() as test_client:
            yield test_client


def _extract_csrf(html: bytes) -> str:
    match = re.search(rb'name="csrf_token"\s+value="([^"]+)"', html)
    assert match is not None, "CSRF token not found in form"
    return match.group(1).decode("utf-8")


def test_register_login_dashboard_logout_flow(client):
    # Dashboard redirects when unauthenticated
    res = client.get("/dashboard")
    assert res.status_code == 302
    assert "/login" in res.headers["Location"]

    # Register a new user
    reg_page = client.get("/register")
    csrf = _extract_csrf(reg_page.data)
    res = client.post(
        "/register",
        data={
            "csrf_token": csrf,
            "username": "alice_dev",
            "email": "alice@example.com",
            "password": "Password123",
            "confirm_password": "Password123",
        },
        follow_redirects=True,
    )
    assert res.status_code == 200
    assert b"Registration successful" in res.data

    # Verify password is hashed in SQLite
    conn = sqlite3.connect(flask_app.app.config["DATABASE"])
    row = conn.execute(
        "SELECT password_hash FROM users WHERE username = ?", ("alice_dev",)
    ).fetchone()
    conn.close()
    assert row is not None
    assert row[0] != "Password123"

    # Login with registered credentials
    login_page = client.get("/login")
    csrf = _extract_csrf(login_page.data)
    res = client.post(
        "/login",
        data={
            "csrf_token": csrf,
            "identifier": "alice_dev",
            "password": "Password123",
        },
        follow_redirects=True,
    )
    assert res.status_code == 200
    assert b"Dashboard" in res.data
    assert b"alice@example.com" in res.data
    assert b"Password123" not in res.data

    # Logout
    csrf = _extract_csrf(res.data)
    res = client.post("/logout", data={"csrf_token": csrf}, follow_redirects=True)
    assert res.status_code == 200
    assert b"logged out securely" in res.data

    # Dashboard is protected again after logout
    res = client.get("/dashboard")
    assert res.status_code == 302


def test_duplicate_username_and_email_rejected(client):
    reg_page = client.get("/register")
    csrf = _extract_csrf(reg_page.data)
    client.post(
        "/register",
        data={
            "csrf_token": csrf,
            "username": "bob_user",
            "email": "bob@example.com",
            "password": "Password123",
            "confirm_password": "Password123",
        },
    )

    # Duplicate username
    reg_page = client.get("/register")
    csrf = _extract_csrf(reg_page.data)
    res = client.post(
        "/register",
        data={
            "csrf_token": csrf,
            "username": "bob_user",
            "email": "other@example.com",
            "password": "Password123",
            "confirm_password": "Password123",
        },
    )
    assert res.status_code == 409
    assert b"already taken" in res.data

    # Duplicate email
    res = client.post(
        "/register",
        data={
            "csrf_token": csrf,
            "username": "bob_two",
            "email": "bob@example.com",
            "password": "Password123",
            "confirm_password": "Password123",
        },
    )
    assert res.status_code == 409
    assert b"already exists" in res.data


def test_csrf_required_on_post(client):
    res = client.post(
        "/login",
        data={"identifier": "nobody", "password": "Password123"},
    )
    assert res.status_code == 400


def test_rate_limiting_blocks_repeated_failures(client):
    login_page = client.get("/login")
    csrf = _extract_csrf(login_page.data)

    for _ in range(flask_app.MAX_LOGIN_ATTEMPTS):
        res = client.post(
            "/login",
            data={"csrf_token": csrf, "identifier": "ghost", "password": "wrong"},
        )
        assert res.status_code == 401

    res = client.post(
        "/login",
        data={"csrf_token": csrf, "identifier": "ghost", "password": "wrong"},
    )
    assert res.status_code == 429
    assert b"Too many failed login attempts" in res.data
