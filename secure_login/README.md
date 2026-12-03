# Secure login system (Python + HTML/CSS + SQLite)

## Run
    pip install -r requirements.txt
    python app.py init-db          # creates app.db from schema.sql
    python app.py create-admin     # first admin (public sign-up only makes "user")
    python app.py                  # http://127.0.0.1:5000

For production, run behind HTTPS (nginx/Caddy + gunicorn) and set:
    FORCE_HTTPS=1  SECRET_KEY=<long random string>

## Structure
    app.py            Flask back end: routes, auth, security controls
    schema.sql        RDBMS tables: users, audit_log
    templates/        HTML (Jinja2, auto-escaped)
    static/style.css  CSS (no JavaScript used)

## CIAAA coverage
| Principle        | Control in this project |
|------------------|-------------------------|
| Confidentiality  | scrypt salted hashes, HttpOnly/SameSite cookies, Secure cookie + HSTS (HTTPS mode), no-store cache header, generic error messages |
| Integrity        | CSRF token on every POST, input validation, parameterized SQL, CHECK/UNIQUE constraints, CSP |
| Availability     | lockout after 5 failures (5 min), 16 KB request cap, 128-char password cap, SQLite WAL |
| Authentication   | username + password, timing-equalized check, session reset on login, 15-min idle timeout |
| Authorization    | role (user/admin) read from the DB each request; /admin restricted to admins |
| Accountability   | audit_log records register, login success/failure, lockout, logout, denied access (with IP) |

## Known limits (extend for real deployments)
- Add per-IP rate limiting (e.g. Flask-Limiter) and MFA (TOTP).
- Add email verification and password reset.
- Use PostgreSQL/MySQL instead of SQLite for multi-user production loads.
