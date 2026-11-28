"""SQLite persistence layer mirroring Watchtower's DynamoDB schema plus clip analysis tracking."""

from __future__ import annotations

from contextlib import contextmanager
from pathlib import Path
import sqlite3
import time
from typing import Any, Iterator
import uuid


TABLES_SQL = """
CREATE TABLE IF NOT EXISTS unclaimed_tokens (
    ring_account_id TEXT PRIMARY KEY,
    access_token TEXT NOT NULL,
    refresh_token TEXT NOT NULL,
    token_type TEXT NOT NULL DEFAULT 'Bearer',
    expires_in INTEGER NOT NULL DEFAULT 14400,
    ring_email TEXT,
    created_at REAL NOT NULL,
    ttl REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS users (
    id TEXT PRIMARY KEY,
    email TEXT UNIQUE NOT NULL,
    email_verified INTEGER NOT NULL DEFAULT 1,
    created_at REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS claimed_tokens (
    user_id TEXT PRIMARY KEY,
    ring_account_id TEXT NOT NULL,
    access_token TEXT NOT NULL,
    refresh_token TEXT NOT NULL,
    expires_in INTEGER NOT NULL DEFAULT 14400,
    ring_email TEXT,
    integration_status TEXT NOT NULL DEFAULT 'completed',
    created_at REAL NOT NULL,
    updated_at REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS webhook_seen (
    request_id TEXT PRIMARY KEY,
    ttl REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS processed_events (
    event_id TEXT PRIMARY KEY,
    request_id TEXT,
    ring_account_id TEXT,
    device_id TEXT,
    event_type TEXT,
    status TEXT NOT NULL,
    clip_path TEXT,
    analysis_summary TEXT,
    error_message TEXT,
    created_at REAL NOT NULL,
    processed_at REAL
);
"""

INDEXES_SQL = """
CREATE INDEX IF NOT EXISTS idx_unclaimed_ttl
    ON unclaimed_tokens (ttl);

CREATE INDEX IF NOT EXISTS idx_claimed_account_id
    ON claimed_tokens (ring_account_id);

CREATE INDEX IF NOT EXISTS idx_processed_events_created_at
    ON processed_events (created_at);
"""


def _table_columns(conn: sqlite3.Connection, table_name: str) -> set[str]:
    rows = conn.execute(f"PRAGMA table_info({table_name})").fetchall()
    return {str(row["name"]) for row in rows}


def _ensure_schema(conn: sqlite3.Connection) -> None:
    """Create tables and migrate legacy pre-Watchtower SQLite schemas in place."""
    conn.executescript(TABLES_SQL)

    if "ttl" not in _table_columns(conn, "unclaimed_tokens"):
        conn.execute("DROP TABLE unclaimed_tokens")
        conn.executescript(TABLES_SQL)

    if "ttl" not in _table_columns(conn, "webhook_seen"):
        conn.execute("DROP TABLE webhook_seen")
        conn.executescript(TABLES_SQL)

    event_cols = _table_columns(conn, "processed_events")
    for col_name, col_def in (
        ("request_id", "TEXT"),
        ("ring_account_id", "TEXT"),
        ("analysis_summary", "TEXT"),
    ):
        if col_name not in event_cols:
            conn.execute(f"ALTER TABLE processed_events ADD COLUMN {col_name} {col_def}")

    conn.executescript(INDEXES_SQL)


def _connect(db_path: Path) -> sqlite3.Connection:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_path), timeout=30.0, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA foreign_keys=ON;")
    return conn


def init_db(db_path: Path) -> None:
    """Create tables and indexes if they do not exist, migrating legacy schemas."""
    with _connect(db_path) as conn:
        _ensure_schema(conn)
        conn.commit()


@contextmanager
def get_connection(db_path: Path) -> Iterator[sqlite3.Connection]:
    """Yield an initialized SQLite connection and commit/close cleanly."""
    conn = _connect(db_path)
    try:
        _ensure_schema(conn)
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


# ── Unclaimed tokens (15-min TTL) ────────────────────────────────────────────


def cleanup_expired_unclaimed_tokens(
    db_path: Path,
    ttl_seconds: int = 900,
    now: float | None = None,
) -> int:
    """Delete unclaimed tokens past their TTL or older than ttl_seconds."""
    current_time = now if now is not None else time.time()
    cutoff = current_time - ttl_seconds
    with get_connection(db_path) as conn:
        cursor = conn.execute(
            "DELETE FROM unclaimed_tokens WHERE ttl <= ? OR created_at < ?",
            (current_time, cutoff),
        )
        return cursor.rowcount


def put_unclaimed_token(
    db_path: Path,
    ring_account_id: str,
    access_token: str,
    refresh_token: str,
    expires_in: int = 14400,
    token_type: str = "Bearer",
    ring_email: str | None = None,
    ttl_seconds: int = 900,
    now: float | None = None,
) -> None:
    """Clean up expired unclaimed tokens and upsert an unclaimed token keyed by ring_account_id."""
    current_time = now if now is not None else time.time()
    ttl = current_time + ttl_seconds
    cutoff = current_time - ttl_seconds
    with get_connection(db_path) as conn:
        conn.execute(
            "DELETE FROM unclaimed_tokens WHERE ttl <= ? OR created_at < ?",
            (current_time, cutoff),
        )
        conn.execute(
            """
            INSERT INTO unclaimed_tokens (
                ring_account_id, access_token, refresh_token, token_type,
                expires_in, ring_email, created_at, ttl
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(ring_account_id) DO UPDATE SET
                access_token = excluded.access_token,
                refresh_token = excluded.refresh_token,
                token_type = excluded.token_type,
                expires_in = excluded.expires_in,
                ring_email = COALESCE(excluded.ring_email, unclaimed_tokens.ring_email),
                created_at = excluded.created_at,
                ttl = excluded.ttl
            """,
            (
                ring_account_id,
                access_token,
                refresh_token,
                token_type,
                int(expires_in),
                ring_email,
                current_time,
                ttl,
            ),
        )


def list_unclaimed_tokens(db_path: Path, now: float | None = None) -> list[dict[str, Any]]:
    """Return all unexpired unclaimed tokens ordered newest-first."""
    current_time = now if now is not None else time.time()
    with get_connection(db_path) as conn:
        rows = conn.execute(
            "SELECT * FROM unclaimed_tokens WHERE ttl > ? ORDER BY created_at DESC",
            (current_time,),
        ).fetchall()
        return [dict(row) for row in rows]


def delete_unclaimed_token(db_path: Path, ring_account_id: str) -> None:
    """Delete an unclaimed token by Ring account ID."""
    with get_connection(db_path) as conn:
        conn.execute(
            "DELETE FROM unclaimed_tokens WHERE ring_account_id = ?",
            (ring_account_id,),
        )


# ── App users & claimed tokens ───────────────────────────────────────────────


def get_or_create_user(
    db_path: Path,
    email: str,
    now: float | None = None,
) -> dict[str, Any]:
    """Auto-provision a passwordless Watchtower user by Ring-verified email."""
    normalized = email.strip().lower()
    current_time = now if now is not None else time.time()
    with get_connection(db_path) as conn:
        row = conn.execute("SELECT * FROM users WHERE email = ?", (normalized,)).fetchone()
        if row is not None:
            return dict(row)
        user_id = str(uuid.uuid4())
        conn.execute(
            "INSERT INTO users (id, email, email_verified, created_at) VALUES (?, ?, 1, ?)",
            (user_id, normalized, current_time),
        )
        created = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
        return dict(created)


def get_user_by_id(db_path: Path, user_id: str) -> dict[str, Any] | None:
    with get_connection(db_path) as conn:
        row = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
        return dict(row) if row else None


def put_claimed_token(
    db_path: Path,
    user_id: str,
    ring_account_id: str,
    access_token: str,
    refresh_token: str,
    expires_in: int = 14400,
    ring_email: str | None = None,
    integration_status: str = "completed",
    created_at: float | None = None,
    now: float | None = None,
) -> dict[str, Any]:
    """Store or update the claimed Ring token for a user."""
    current_time = now if now is not None else time.time()
    token_created = created_at if created_at is not None else current_time
    with get_connection(db_path) as conn:
        conn.execute(
            """
            INSERT INTO claimed_tokens (
                user_id, ring_account_id, access_token, refresh_token,
                expires_in, ring_email, integration_status, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(user_id) DO UPDATE SET
                ring_account_id = excluded.ring_account_id,
                access_token = excluded.access_token,
                refresh_token = excluded.refresh_token,
                expires_in = excluded.expires_in,
                ring_email = COALESCE(excluded.ring_email, claimed_tokens.ring_email),
                integration_status = excluded.integration_status,
                created_at = excluded.created_at,
                updated_at = excluded.updated_at
            """,
            (
                user_id,
                ring_account_id,
                access_token,
                refresh_token,
                int(expires_in),
                ring_email,
                integration_status,
                token_created,
                current_time,
            ),
        )
        row = conn.execute(
            "SELECT * FROM claimed_tokens WHERE user_id = ?", (user_id,)
        ).fetchone()
        return dict(row)


def replace_claimed_token(
    db_path: Path,
    user_id: str,
    access_token: str,
    refresh_token: str,
    expires_in: int,
    expected_refresh_token: str,
    now: float | None = None,
) -> bool:
    """Conditionally save a refreshed token pair only if refresh_token hasn't already rotated."""
    current_time = now if now is not None else time.time()
    with get_connection(db_path) as conn:
        cursor = conn.execute(
            """
            UPDATE claimed_tokens
            SET access_token = ?,
                refresh_token = ?,
                expires_in = ?,
                created_at = ?,
                updated_at = ?
            WHERE user_id = ? AND refresh_token = ?
            """,
            (
                access_token,
                refresh_token,
                int(expires_in),
                current_time,
                current_time,
                user_id,
                expected_refresh_token,
            ),
        )
        return cursor.rowcount > 0


def get_claimed_token(db_path: Path, user_id: str) -> dict[str, Any] | None:
    with get_connection(db_path) as conn:
        row = conn.execute(
            "SELECT * FROM claimed_tokens WHERE user_id = ?", (user_id,)
        ).fetchone()
        return dict(row) if row else None


def find_claimed_tokens_by_account_id(
    db_path: Path,
    ring_account_id: str,
) -> list[dict[str, Any]]:
    with get_connection(db_path) as conn:
        rows = conn.execute(
            "SELECT * FROM claimed_tokens WHERE ring_account_id = ? ORDER BY updated_at DESC",
            (ring_account_id,),
        ).fetchall()
        return [dict(row) for row in rows]


def get_latest_claimed_token(db_path: Path) -> dict[str, Any] | None:
    """Return the most recently updated claimed token (used by background worker fallback)."""
    with get_connection(db_path) as conn:
        row = conn.execute(
            "SELECT * FROM claimed_tokens ORDER BY updated_at DESC LIMIT 1"
        ).fetchone()
        return dict(row) if row else None


def delete_account_data(
    db_path: Path,
    user_id: str | None = None,
    email: str | None = None,
    ring_account_id: str | None = None,
) -> int:
    """Delete all stored Watchtower records for a user/Ring account (app deletion or removal webhook)."""
    deleted = 0
    with get_connection(db_path) as conn:
        if not email and user_id:
            user_row = conn.execute("SELECT email FROM users WHERE id = ?", (user_id,)).fetchone()
            if user_row:
                email = user_row["email"]

        if user_id:
            deleted += conn.execute("DELETE FROM claimed_tokens WHERE user_id = ?", (user_id,)).rowcount
            deleted += conn.execute("DELETE FROM users WHERE id = ?", (user_id,)).rowcount
        if email:
            deleted += conn.execute("DELETE FROM users WHERE email = ?", (email.lower(),)).rowcount
        if ring_account_id:
            linked_rows = conn.execute(
                "SELECT user_id, ring_email FROM claimed_tokens WHERE ring_account_id = ?",
                (ring_account_id,),
            ).fetchall()
            for r in linked_rows:
                deleted += conn.execute("DELETE FROM claimed_tokens WHERE user_id = ?", (r["user_id"],)).rowcount
                deleted += conn.execute("DELETE FROM users WHERE id = ?", (r["user_id"],)).rowcount
                if r["ring_email"]:
                    deleted += conn.execute(
                        "DELETE FROM users WHERE email = ?", (r["ring_email"].lower(),)
                    ).rowcount
            deleted += conn.execute(
                "DELETE FROM unclaimed_tokens WHERE ring_account_id = ?",
                (ring_account_id,),
            ).rowcount
    return deleted


# ── Webhook deduplication (meta.request_id, 24h TTL) ─────────────────────────


def mark_webhook_seen(
    db_path: Path,
    request_id: str,
    ttl_seconds: int = 86400,
    now: float | None = None,
) -> bool:
    """Record a webhook request_id idempotently. Returns False if already seen."""
    current_time = now if now is not None else time.time()
    ttl = current_time + ttl_seconds
    with get_connection(db_path) as conn:
        conn.execute("DELETE FROM webhook_seen WHERE ttl <= ?", (current_time,))
        cursor = conn.execute(
            "INSERT OR IGNORE INTO webhook_seen (request_id, ttl) VALUES (?, ?)",
            (request_id, ttl),
        )
        return cursor.rowcount > 0


def unmark_webhook_seen(db_path: Path, request_id: str) -> None:
    """Remove a request_id so Ring's retry is processed if transient handling failed."""
    with get_connection(db_path) as conn:
        conn.execute("DELETE FROM webhook_seen WHERE request_id = ?", (request_id,))


# ── Video clip & event processing log ────────────────────────────────────────


def record_event_queued(
    db_path: Path,
    event_id: str,
    request_id: str | None = None,
    ring_account_id: str | None = None,
    device_id: str | None = None,
    event_type: str | None = None,
    now: float | None = None,
) -> bool:
    """Insert an incoming webhook event idempotently. Returns False if duplicate event_id."""
    current_time = now if now is not None else time.time()
    with get_connection(db_path) as conn:
        cursor = conn.execute(
            """
            INSERT OR IGNORE INTO processed_events (
                event_id, request_id, ring_account_id, device_id, event_type, status, created_at
            ) VALUES (?, ?, ?, ?, ?, 'queued', ?)
            """,
            (event_id, request_id, ring_account_id, device_id, event_type, current_time),
        )
        return cursor.rowcount > 0


def update_event_status(
    db_path: Path,
    event_id: str,
    status: str,
    clip_path: str | None = None,
    analysis_summary: str | None = None,
    error_message: str | None = None,
    now: float | None = None,
) -> None:
    """Update status, saved clip path, and analysis result for a tracked event."""
    current_time = now if now is not None else time.time()
    with get_connection(db_path) as conn:
        conn.execute(
            """
            UPDATE processed_events
            SET status = ?,
                clip_path = COALESCE(?, clip_path),
                analysis_summary = COALESCE(?, analysis_summary),
                error_message = ?,
                processed_at = ?
            WHERE event_id = ?
            """,
            (status, clip_path, analysis_summary, error_message, current_time, event_id),
        )


def get_event(db_path: Path, event_id: str) -> dict[str, Any] | None:
    with get_connection(db_path) as conn:
        row = conn.execute(
            "SELECT * FROM processed_events WHERE event_id = ?", (event_id,)
        ).fetchone()
        return dict(row) if row else None


def list_recent_events(db_path: Path, limit: int = 25) -> list[dict[str, Any]]:
    with get_connection(db_path) as conn:
        rows = conn.execute(
            """
            SELECT event_id, request_id, ring_account_id, device_id, event_type,
                   status, clip_path, analysis_summary, error_message, created_at, processed_at
            FROM processed_events
            ORDER BY created_at DESC
            LIMIT ?
            """,
            (limit,),
        ).fetchall()
        return [dict(row) for row in rows]


def get_dashboard_stats(
    db_path: Path,
    recent_hours: int = 24,
    now: float | None = None,
) -> dict[str, Any]:
    """Return Watchtower linking status and recent clip processing metrics."""
    current_time = now if now is not None else time.time()
    recent_cutoff = current_time - (recent_hours * 3600)

    with get_connection(db_path) as conn:
        account = conn.execute(
            """
            SELECT user_id, ring_account_id, ring_email, integration_status, created_at, updated_at
            FROM claimed_tokens
            ORDER BY updated_at DESC
            LIMIT 1
            """
        ).fetchone()

        recent_row = conn.execute(
            """
            SELECT COUNT(*) AS cnt
            FROM processed_events
            WHERE status IN ('downloaded', 'analyzed')
              AND created_at >= ?
            """,
            (recent_cutoff,),
        ).fetchone()

        total_row = conn.execute(
            """
            SELECT COUNT(*) AS cnt
            FROM processed_events
            WHERE status IN ('downloaded', 'analyzed')
            """
        ).fetchone()

        unclaimed_row = conn.execute(
            "SELECT COUNT(*) AS cnt FROM unclaimed_tokens WHERE ttl > ?",
            (current_time,),
        ).fetchone()

        recent_events = conn.execute(
            """
            SELECT event_id, device_id, event_type, status, clip_path,
                   analysis_summary, error_message, created_at, processed_at
            FROM processed_events
            ORDER BY created_at DESC
            LIMIT 15
            """
        ).fetchall()

        return {
            "is_linked": account is not None,
            "linked_account": dict(account) if account else None,
            "pending_unclaimed_tokens": int(unclaimed_row["cnt"]),
            "recent_clips_count": int(recent_row["cnt"]),
            "total_clips_count": int(total_row["cnt"]),
            "recent_events": [dict(row) for row in recent_events],
        }
