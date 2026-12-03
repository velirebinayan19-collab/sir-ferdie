"""
Secure login system: Flask (Python) + SQLite (RDBMS) + HTML/CSS.

CIAAA mapping
  Confidentiality  - salted scrypt password hashes, HttpOnly/SameSite cookies,
                     optional Secure cookies + HSTS, no-store caching, generic errors
  Integrity        - parameterized SQL, CSRF tokens, input validation, DB constraints
  Availability     - account lockout against brute force, request size limit,
                     password length cap (hash DoS), SQLite WAL mode
  Authentication   - username + password, session reset on login, idle timeout
  Authorization    - role check read from the DB on every request (user / admin)
  Accountability   - audit_log table records every security-relevant event

Run:
  pip install -r requirements.txt
  python app.py init-db
  python app.py create-admin
  python app.py
"""
import getpass
import os
import re
import secrets
import sqlite3
import sys
from datetime import datetime, timedelta, timezone
from functools import wraps

from flask import (Flask, abort, flash, g, redirect, render_template,
                   request, session, url_for)
from werkzeug.security import check_password_hash, generate_password_hash

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.environ.get("DB_PATH", os.path.join(BASE_DIR, "app.db"))
KEY_PATH = os.path.join(BASE_DIR, ".secret_key")

MAX_FAILED = 5        # failed logins before lockout
LOCK_MINUTES = 5      # lockout length
IDLE_MINUTES = 15     # session idle timeout
USE_HTTPS = os.environ.get("FORCE_HTTPS") == "1"


def load_secret_key():
    """Secret key from env, else a random key stored with owner-only permissions."""
    env = os.environ.get("SECRET_KEY")
    if env:
        return env
    if not os.path.exists(KEY_PATH):
        fd = os.open(KEY_PATH, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as f:
            f.write(secrets.token_hex(32))
    with open(KEY_PATH) as f:
        return f.read().strip()


app = Flask(__name__)
app.config.update(
    SECRET_KEY=load_secret_key(),
    SESSION_COOKIE_HTTPONLY=True,       # JS cannot read the cookie
    SESSION_COOKIE_SAMESITE="Lax",      # blunts cross-site request forgery
    SESSION_COOKIE_SECURE=USE_HTTPS,    # only sent over HTTPS when enabled
    PERMANENT_SESSION_LIFETIME=timedelta(minutes=IDLE_MINUTES),
    SESSION_REFRESH_EACH_REQUEST=True,  # sliding idle timeout
    MAX_CONTENT_LENGTH=16 * 1024,       # reject oversized requests
)

# Used so a missing username takes as long as a wrong password (no user enumeration).
DUMMY_HASH = generate_password_hash("dummy-password-for-timing")


# ---------------------------------------------------------------- database
def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH, timeout=10)
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys = ON")
    return g.db


@app.teardown_appcontext
def close_db(_exc):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db():
    with sqlite3.connect(DB_PATH) as db:
        db.execute("PRAGMA journal_mode = WAL")
        with open(os.path.join(BASE_DIR, "schema.sql")) as f:
            db.executescript(f.read())


def now():
    return datetime.now(timezone.utc)


def iso(dt):
    return dt.strftime("%Y-%m-%dT%H:%M:%S+00:00")


def parse(ts):
    return datetime.fromisoformat(ts)


def audit(event, user_id=None, username=None):
    db = get_db()
    db.execute(
        "INSERT INTO audit_log (user_id, username, event, ip, user_agent, created_at) "
        "VALUES (?, ?, ?, ?, ?, ?)",
        (user_id, username, event, request.remote_addr,
         (request.headers.get("User-Agent") or "")[:200], iso(now())),
    )
    db.commit()


# -------------------------------------------------------------- validation
USERNAME_RE = re.compile(r"^[A-Za-z0-9_]{3,30}$")
EMAIL_RE = re.compile(r"^[^@\s]{1,64}@[^@\s]{1,255}\.[^@\s]{2,}$")


def password_problem(pw):
    if len(pw) < 10:
        return "Password must be at least 10 characters."
    if len(pw) > 128:
        return "Password must be 128 characters or fewer."
    if not (re.search(r"[a-z]", pw) and re.search(r"[A-Z]", pw) and re.search(r"\d", pw)):
        return "Password needs a lowercase letter, an uppercase letter and a number."
    return None


# --------------------------------------------------- CSRF / session / headers
def csrf_token():
    if "csrf" not in session:
        session["csrf"] = secrets.token_urlsafe(32)
    return session["csrf"]


app.jinja_env.globals["csrf_token"] = csrf_token


@app.before_request
def before():
    session.permanent = True
    if request.method == "POST":
        sent = request.form.get("csrf_token", "").encode()
        expected = session.get("csrf", "").encode()
        if not expected or not secrets.compare_digest(sent, expected):
            abort(400)
    g.user = None
    uid = session.get("user_id")
    if uid is not None:
        # Re-read from the DB so role changes and deleted accounts apply immediately.
        g.user = get_db().execute(
            "SELECT id, username, email, role FROM users WHERE id = ?", (uid,)
        ).fetchone()
        if g.user is None:
            session.clear()


@app.after_request
def secure_headers(resp):
    resp.headers["Content-Security-Policy"] = (
        "default-src 'self'; style-src 'self'; script-src 'none'; "
        "frame-ancestors 'none'; form-action 'self'; base-uri 'none'"
    )
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Referrer-Policy"] = "no-referrer"
    resp.headers["Cache-Control"] = "no-store"
    if USE_HTTPS:
        resp.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    return resp


# ------------------------------------------------------------ authorization
def login_required(view):
    @wraps(view)
    def wrapped(*a, **kw):
        if g.user is None:
            return redirect(url_for("login"))
        return view(*a, **kw)
    return wrapped


def role_required(role):
    def deco(view):
        @wraps(view)
        @login_required
        def wrapped(*a, **kw):
            if g.user["role"] != role:
                audit("ACCESS_DENIED", g.user["id"], g.user["username"])
                abort(403)
            return view(*a, **kw)
        return wrapped
    return deco


# ------------------------------------------------------------------- routes
@app.route("/")
def index():
    return redirect(url_for("dashboard" if g.user else "login"))


@app.route("/register", methods=["GET", "POST"])
def register():
    if g.user:
        return redirect(url_for("dashboard"))
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        email = request.form.get("email", "").strip()
        password = request.form.get("password", "")
        confirm = request.form.get("confirm", "")

        error = None
        if not USERNAME_RE.match(username):
            error = "Username must be 3-30 letters, numbers or underscores."
        elif not EMAIL_RE.match(email) or len(email) > 254:
            error = "Enter a valid email address."
        elif password != confirm:
            error = "Passwords do not match."
        else:
            error = password_problem(password)

        if error is None:
            db = get_db()
            try:
                db.execute(
                    "INSERT INTO users (username, email, password_hash, role, created_at) "
                    "VALUES (?, ?, ?, 'user', ?)",
                    (username, email, generate_password_hash(password), iso(now())),
                )
                db.commit()
            except sqlite3.IntegrityError:
                error = "That username or email is already in use."
            else:
                audit("REGISTER", username=username)
                flash("Account created. You can sign in now.", "ok")
                return redirect(url_for("login"))
        flash(error, "error")
    return render_template("register.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if g.user:
        return redirect(url_for("dashboard"))
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")[:128]
        db = get_db()
        user = db.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()

        locked = bool(user and user["locked_until"] and parse(user["locked_until"]) > now())
        password_ok = check_password_hash(user["password_hash"] if user else DUMMY_HASH, password)

        if user and password_ok and not locked:
            db.execute("UPDATE users SET failed_attempts = 0, locked_until = NULL WHERE id = ?",
                       (user["id"],))
            db.commit()
            session.clear()                      # new session on login (anti-fixation)
            session["user_id"] = user["id"]
            csrf_token()
            audit("LOGIN_SUCCESS", user["id"], user["username"])
            return redirect(url_for("dashboard"))

        if user and not locked:
            failed = user["failed_attempts"] + 1
            if failed >= MAX_FAILED:
                db.execute("UPDATE users SET failed_attempts = 0, locked_until = ? WHERE id = ?",
                           (iso(now() + timedelta(minutes=LOCK_MINUTES)), user["id"]))
                audit("ACCOUNT_LOCKED", user["id"], user["username"])
            else:
                db.execute("UPDATE users SET failed_attempts = ? WHERE id = ?", (failed, user["id"]))
            db.commit()
        audit("LOGIN_BLOCKED" if locked else "LOGIN_FAILURE",
              user["id"] if user else None, username[:30])
        # One generic message: never reveal which part was wrong or that an account is locked.
        flash("Sign-in failed. Check your details, or try again in a few minutes.", "error")
    return render_template("login.html")


@app.route("/logout", methods=["POST"])
@login_required
def logout():
    audit("LOGOUT", g.user["id"], g.user["username"])
    session.clear()
    flash("You have signed out.", "ok")
    return redirect(url_for("login"))


@app.route("/dashboard")
@login_required
def dashboard():
    return render_template("dashboard.html")


@app.route("/admin")
@role_required("admin")
def admin():
    db = get_db()
    users = db.execute(
        "SELECT id, username, email, role, locked_until, created_at FROM users ORDER BY id"
    ).fetchall()
    events = db.execute(
        "SELECT created_at, event, username, ip FROM audit_log ORDER BY id DESC LIMIT 50"
    ).fetchall()
    return render_template("admin.html", users=users, events=events)


@app.errorhandler(400)
@app.errorhandler(403)
@app.errorhandler(404)
@app.errorhandler(413)
def http_error(e):
    return render_template("error.html", code=e.code, name=e.name), e.code


# --------------------------------------------------------------------- CLI
def create_admin():
    init_db()
    username = input("Admin username: ").strip()
    email = input("Admin email: ").strip()
    if not USERNAME_RE.match(username) or not EMAIL_RE.match(email):
        sys.exit("Invalid username or email.")
    pw = getpass.getpass("Password: ")
    problem = password_problem(pw)
    if problem:
        sys.exit(problem)
    if pw != getpass.getpass("Confirm password: "):
        sys.exit("Passwords do not match.")
    with sqlite3.connect(DB_PATH) as db:
        db.execute(
            "INSERT INTO users (username, email, password_hash, role, created_at) "
            "VALUES (?, ?, ?, 'admin', ?)",
            (username, email, generate_password_hash(pw), iso(now())),
        )
    print("Admin created.")


if __name__ == "__main__":
    cmd = sys.argv[1] if len(sys.argv) > 1 else "run"
    if cmd == "init-db":
        init_db()
        print("Database ready.")
    elif cmd == "create-admin":
        create_admin()
    else:
        init_db()
        app.run(host="127.0.0.1", port=5000, debug=False)
