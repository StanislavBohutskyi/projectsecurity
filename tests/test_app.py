import os
import re
import pytest

os.environ.setdefault("SECRET_KEY", "test-secret-key-for-pytest")

from src import app as app_module
from werkzeug.security import generate_password_hash


@pytest.fixture
def client(tmp_path, monkeypatch):
    database = tmp_path / "test.db"
    monkeypatch.setattr(app_module, "DATABASE", str(database))

    app_module.app.config.update(
        TESTING=True,
        WTF_CSRF_ENABLED=True,
        SECRET_KEY="test-secret-key"
    )

    app_module.init_db()

    return app_module.app.test_client()


def get_csrf_token(client, page):
    response = client.get(page)
    html = response.get_data(as_text=True)

    match = re.search(
        r'name="csrf_token"[^>]*value="([^"]+)"',
        html
    )

    assert match is not None
    return match.group(1)


def test_homepage(client):
    response = client.get("/")
    assert response.status_code == 200


def test_dashboard_requires_authentication(client):
    response = client.get("/dashboard")
    assert response.status_code == 302
    assert "/login" in response.location


def test_registration(client):
    token = get_csrf_token(client, "/register")

    response = client.post("/register", data={
        "username": "testuser",
        "password": "password123",
        "csrf_token": token
    })

    assert response.status_code == 302
    assert "/login" in response.location


def test_duplicate_registration(client):
    token = get_csrf_token(client, "/register")

    client.post("/register", data={
        "username": "testuser",
        "password": "password123",
        "csrf_token": token
    })

    token = get_csrf_token(client, "/register")

    response = client.post("/register", data={
        "username": "testuser",
        "password": "password123",
        "csrf_token": token
    })

    assert response.status_code == 200
    assert b"Username already exists" in response.data


def test_login_success(client):
    with app_module.get_db() as db:
        db.execute(
            "INSERT INTO users (username, password_hash) VALUES (?, ?)",
            ("student", generate_password_hash("password123"))
        )

    token = get_csrf_token(client, "/login")

    response = client.post("/login", data={
        "username": "student",
        "password": "password123",
        "csrf_token": token
    })

    assert response.status_code == 302
    assert "/dashboard" in response.location


def test_login_invalid_password(client):
    with app_module.get_db() as db:
        db.execute(
            "INSERT INTO users (username, password_hash) VALUES (?, ?)",
            ("student", generate_password_hash("password123"))
        )

    token = get_csrf_token(client, "/login")

    response = client.post("/login", data={
        "username": "student",
        "password": "wrongpassword",
        "csrf_token": token
    })

    assert response.status_code == 200
    assert b"Invalid username or password" in response.data


def test_logout(client):
    with client.session_transaction() as session:
        session["user_id"] = 1
        session["username"] = "student"

    response = client.get("/logout")

    assert response.status_code == 302

    response = client.get("/dashboard")
    assert response.status_code == 302


def test_security_headers(client):
    response = client.get("/")

    assert response.headers["X-Content-Type-Options"] == "nosniff"
    assert response.headers["X-Frame-Options"] == "DENY"
    assert response.headers["Cache-Control"] == "no-store"
    assert response.headers["Cross-Origin-Opener-Policy"] == "same-origin"


def test_csrf_protection(client):
    response = client.post("/login", data={
        "username": "student",
        "password": "password123"
    })

    assert response.status_code == 400
