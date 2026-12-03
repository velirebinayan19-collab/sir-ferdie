-- RDBMS schema (SQLite). Constraints enforce integrity at the database level.
CREATE TABLE IF NOT EXISTS users (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    username        TEXT    NOT NULL UNIQUE COLLATE NOCASE
                    CHECK (length(username) BETWEEN 3 AND 30),
    email           TEXT    NOT NULL UNIQUE COLLATE NOCASE,
    password_hash   TEXT    NOT NULL,                 -- salted scrypt hash, never plaintext
    role            TEXT    NOT NULL DEFAULT 'user'
                    CHECK (role IN ('user', 'admin')), -- Authorization
    failed_attempts INTEGER NOT NULL DEFAULT 0,
    locked_until    TEXT,                              -- UTC ISO time, NULL = not locked
    created_at      TEXT    NOT NULL
);

-- Accountability: who did what, when, from where.
CREATE TABLE IF NOT EXISTS audit_log (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id    INTEGER REFERENCES users(id) ON DELETE SET NULL,
    username   TEXT,
    event      TEXT NOT NULL,
    ip         TEXT,
    user_agent TEXT,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_audit_created ON audit_log(created_at);
