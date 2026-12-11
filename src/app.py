import os
import sqlite3
import logging

from flask import (
    Flask, render_template, request,
    redirect, url_for, session, flash
)

from flask_wtf import FlaskForm
from flask_wtf.csrf import CSRFProtect
from wtforms import StringField, PasswordField, SubmitField
from wtforms.validators import DataRequired
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.serving import WSGIRequestHandler


class SecureRequestHandler(WSGIRequestHandler):
    server_version = "WebServer"
    sys_version = ""

# Application configuration
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATABASE = os.path.join(BASE_DIR, "database.db")

app = Flask(__name__)

app.secret_key = os.environ.get("SECRET_KEY")

if not app.secret_key:
    raise RuntimeError("SECRET_KEY environment variable is required")
# Security configuration
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SECURE=False,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_PATH="/",
    SESSION_COOKIE_NAME="session"
)


# Security response headers
@app.after_request
def add_security_headers(response):
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; "
        "script-src 'self'; "
        "style-src 'self' 'unsafe-inline'; "
        "img-src 'self' data:; "
        "object-src 'none'; "
        "frame-ancestors 'none'; "
        "base-uri 'self'; "
        "form-action 'self'"
    )
    response.headers["Permissions-Policy"] = (
        "camera=(), microphone=(), geolocation=()"
    )
    response.headers["Cross-Origin-Embedder-Policy"] = "require-corp"
    response.headers["Cross-Origin-Opener-Policy"] = "same-origin"
    response.headers["Cache-Control"] = "no-store"

    return response
# CSRF protection
csrf = CSRFProtect(app)


# Authentication form
class LoginForm(FlaskForm):
    username = StringField(
        "Username",
        validators=[DataRequired()]
    )

    password = PasswordField(
        "Password",
        validators=[DataRequired()]
    )

    submit = SubmitField("Submit")


# Security logging
logging.basicConfig(
    filename=os.path.join(BASE_DIR, "security.log"),
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(message)s"
)


# Database connection
def get_db():
    connection = sqlite3.connect(DATABASE)
    connection.row_factory = sqlite3.Row
    return connection


# Database initialization
def init_db():
    with get_db() as db:
        db.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL
            )
        """)


# Home page
@app.route("/")
def index():
    return render_template("index.html")


# User registration
@app.route("/register", methods=["GET", "POST"])
def register():
    form = LoginForm()

    if form.validate_on_submit():
        username = form.username.data.strip()
        password = form.password.data

        if not username or len(password) < 8:
            flash(
                "Username is required and password must contain "
                "at least 8 characters."
            )
            return render_template("register.html", form=form)

        password_hash = generate_password_hash(password)

        try:
            with get_db() as db:
                db.execute(
                    """
                    INSERT INTO users (username, password_hash)
                    VALUES (?, ?)
                    """,
                    (username, password_hash)
                )

            logging.info("REGISTRATION_SUCCESS username=%s", username)

            flash("Registration successful. You can log in.")
            return redirect(url_for("login"))

        except sqlite3.IntegrityError:
            flash("Username already exists.")

    return render_template("register.html", form=form)


# User authentication
@app.route("/login", methods=["GET", "POST"])
def login():
    form = LoginForm()

    if form.validate_on_submit():
        username = form.username.data.strip()
        password = form.password.data

        with get_db() as db:
            user = db.execute(
                "SELECT * FROM users WHERE username = ?",
                (username,)
            ).fetchone()

        if user and check_password_hash(
            user["password_hash"], password
        ):
            session.clear()
            session["user_id"] = user["id"]
            session["username"] = user["username"]

            logging.info("LOGIN_SUCCESS username=%s", username)

            return redirect(url_for("dashboard"))

        logging.warning("LOGIN_FAILED username=%s", username)
        flash("Invalid username or password.")

    return render_template("login.html", form=form)


# Protected dashboard
@app.route("/dashboard")
def dashboard():
    if "user_id" not in session:
        return redirect(url_for("login"))

    return render_template(
        "dashboard.html",
        username=session["username"]
    )


# User logout
@app.route("/logout")
def logout():
    username = session.get("username", "unknown")

    session.clear()

    logging.info("LOGOUT username=%s", username)

    return redirect(url_for("index"))


# User search
@app.route("/search")
def search():
    query = request.args.get("q", "").strip()

    with get_db() as db:
        users = db.execute(
            "SELECT username FROM users WHERE username LIKE ?",
            (f"%{query}%",)
        ).fetchall()

    return render_template(
        "search.html",
        users=users,
        query=query
    )


# Custom 404 error page
@app.errorhandler(404)
def not_found(error):
    return render_template("404.html"), 404


# Application entry point
if __name__ == "__main__":
    init_db()

    app.run(
    host="127.0.0.1",
    port=5000,
    debug=False,
    request_handler=SecureRequestHandler
)
