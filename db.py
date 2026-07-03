"""
Database connection layer.

Primary target: PostgreSQL (set DB_BACKEND=postgres, the default).
Local testing fallback: SQLite (set DB_BACKEND=sqlite) -- useful for running
this project on a machine without a Postgres server, or in CI.

All queries throughout the codebase are written using Postgres-style '%s'
placeholders. When running against SQLite, this module transparently
rewrites '%s' -> '?' so the same query strings work on both backends.
"""

import os

BACKEND = os.getenv("DB_BACKEND", "postgres").lower()  # "postgres" or "sqlite"

SCHEMA_POSTGRES = """
CREATE TABLE IF NOT EXISTS users (
    id SERIAL PRIMARY KEY,
    username VARCHAR(50) UNIQUE NOT NULL,
    email VARCHAR(120) UNIQUE NOT NULL,
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMP NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS roles (
    id SERIAL PRIMARY KEY,
    name VARCHAR(50) UNIQUE NOT NULL,
    description VARCHAR(255)
);

CREATE TABLE IF NOT EXISTS permissions (
    id SERIAL PRIMARY KEY,
    name VARCHAR(50) UNIQUE NOT NULL,
    description VARCHAR(255)
);

CREATE TABLE IF NOT EXISTS role_permissions (
    role_id INTEGER NOT NULL REFERENCES roles(id) ON DELETE CASCADE,
    permission_id INTEGER NOT NULL REFERENCES permissions(id) ON DELETE CASCADE,
    PRIMARY KEY (role_id, permission_id)
);

CREATE TABLE IF NOT EXISTS user_roles (
    id SERIAL PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    role_id INTEGER NOT NULL REFERENCES roles(id) ON DELETE CASCADE,
    granted_by VARCHAR(50) NOT NULL,
    granted_at TIMESTAMP NOT NULL DEFAULT NOW(),
    expires_at TIMESTAMP,
    is_active BOOLEAN NOT NULL DEFAULT TRUE
);

CREATE TABLE IF NOT EXISTS access_requests (
    id SERIAL PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    requested_role_id INTEGER NOT NULL REFERENCES roles(id) ON DELETE CASCADE,
    status VARCHAR(20) NOT NULL DEFAULT 'pending',
    justification VARCHAR(255),
    requested_at TIMESTAMP NOT NULL DEFAULT NOW(),
    reviewed_by VARCHAR(50),
    reviewed_at TIMESTAMP,
    review_note VARCHAR(255),
    expires_at TIMESTAMP
);

CREATE TABLE IF NOT EXISTS audit_log (
    id SERIAL PRIMARY KEY,
    ts TIMESTAMP NOT NULL DEFAULT NOW(),
    actor VARCHAR(50) NOT NULL,
    action VARCHAR(50) NOT NULL,
    details VARCHAR(500),
    prev_hash VARCHAR(64) NOT NULL,
    curr_hash VARCHAR(64) NOT NULL
);
"""

SCHEMA_SQLITE = """
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE NOT NULL,
    email TEXT UNIQUE NOT NULL,
    is_active INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS roles (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT UNIQUE NOT NULL,
    description TEXT
);

CREATE TABLE IF NOT EXISTS permissions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT UNIQUE NOT NULL,
    description TEXT
);

CREATE TABLE IF NOT EXISTS role_permissions (
    role_id INTEGER NOT NULL REFERENCES roles(id) ON DELETE CASCADE,
    permission_id INTEGER NOT NULL REFERENCES permissions(id) ON DELETE CASCADE,
    PRIMARY KEY (role_id, permission_id)
);

CREATE TABLE IF NOT EXISTS user_roles (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    role_id INTEGER NOT NULL REFERENCES roles(id) ON DELETE CASCADE,
    granted_by TEXT NOT NULL,
    granted_at TEXT NOT NULL DEFAULT (datetime('now')),
    expires_at TEXT,
    is_active INTEGER NOT NULL DEFAULT 1
);

CREATE TABLE IF NOT EXISTS access_requests (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    requested_role_id INTEGER NOT NULL REFERENCES roles(id) ON DELETE CASCADE,
    status TEXT NOT NULL DEFAULT 'pending',
    justification TEXT,
    requested_at TEXT NOT NULL DEFAULT (datetime('now')),
    reviewed_by TEXT,
    reviewed_at TEXT,
    review_note TEXT,
    expires_at TEXT
);

CREATE TABLE IF NOT EXISTS audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts TEXT NOT NULL DEFAULT (datetime('now')),
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    details TEXT,
    prev_hash TEXT NOT NULL,
    curr_hash TEXT NOT NULL
);
"""


def get_connection():
    if BACKEND == "postgres":
        import psycopg2
        return psycopg2.connect(
            host=os.getenv("PGHOST", "localhost"),
            port=os.getenv("PGPORT", "5432"),
            dbname=os.getenv("PGDATABASE", "access_governance"),
            user=os.getenv("PGUSER", "postgres"),
            password=os.getenv("PGPASSWORD", "postgres"),
        )
    elif BACKEND == "sqlite":
        import sqlite3
        conn = sqlite3.connect(os.getenv("SQLITE_PATH", "access_governance.db"))
        conn.execute("PRAGMA foreign_keys = ON")
        return conn
    else:
        raise ValueError(f"Unknown DB_BACKEND: {BACKEND}")


def init_db():
    """Create all tables if they don't already exist."""
    conn = get_connection()
    cur = conn.cursor()
    schema = SCHEMA_POSTGRES if BACKEND == "postgres" else SCHEMA_SQLITE
    if BACKEND == "sqlite":
        cur.executescript(schema)
    else:
        cur.execute(schema)
    conn.commit()
    cur.close()
    conn.close()


def run(query, params=(), fetch=None):
    """
    Execute a query written with Postgres-style '%s' placeholders.
    fetch: None (no return), 'one', or 'all'.
    Returns the new row's id for INSERT statements when fetch is None
    and the query is an INSERT (Postgres only, via RETURNING id — caller
    must add RETURNING id explicitly if they need it back).
    """
    conn = get_connection()
    cur = conn.cursor()
    q = query if BACKEND == "postgres" else query.replace("%s", "?")
    cur.execute(q, params)

    result = None
    if fetch == "one":
        result = cur.fetchone()
    elif fetch == "all":
        result = cur.fetchall()

    last_id = cur.lastrowid if BACKEND == "sqlite" else None
    conn.commit()
    cur.close()
    conn.close()
    return result if fetch else last_id


def run_returning_id(query, params=()):
    """
    Insert helper that returns the new row's id on both backends.
    Caller writes the query WITHOUT 'RETURNING id' — this function adds it
    automatically for Postgres, and uses lastrowid for SQLite.
    """
    if BACKEND == "postgres":
        conn = get_connection()
        cur = conn.cursor()
        cur.execute(query + " RETURNING id", params)
        new_id = cur.fetchone()[0]
        conn.commit()
        cur.close()
        conn.close()
        return new_id
    else:
        return run(query, params)
