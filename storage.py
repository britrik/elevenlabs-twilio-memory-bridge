"""SQLite storage layer for the voice-agent bridge.

Owns the database connection, schema, transactions and full-text search for
``memory.py``. Everything uses the Python standard library ``sqlite3``
module — no external database or dependency.

Design notes
------------
* WAL mode (``PRAGMA journal_mode=WAL``) plus ``busy_timeout`` are the two
  non-negotiable pragmas: the bridge has concurrent Twilio webhook and
  ElevenLabs callback writers, and WAL lets readers proceed while one writer
  holds the lock.
* ``PRAGMA foreign_keys=ON`` is set on every connection. ``memories``,
  ``notes`` and ``sessions`` rows reference ``callers(phone_hash)``;
  ``ensure_caller`` upserts the caller row in the same transaction so the
  foreign key always holds. Global notes (``phone_hash IS NULL``) carry no
  reference.
* FTS5 external-content tables (``memories_fts``, ``notes_fts``) are kept in
  sync by AFTER INSERT/UPDATE/DELETE triggers, so the index can never drift
  from the base tables regardless of which writer path stored the row.

Encryption interaction
----------------------
The triggers index whatever is stored in the base tables. When
``DATA_ENCRYPTION_KEY`` is configured, facts and notes are stored as Fernet
ciphertext, so the FTS index holds ciphertext and ``MATCH`` cannot find
plaintext terms. Callers must therefore use FTS search only for plaintext
databases and fall back to a scan-and-decrypt substring match when
encryption is active (``memory.py`` implements this fallback). The FTS index
never weakens encryption at rest: it only ever contains what the base table
contains.
"""

from __future__ import annotations

import logging
import os
import re
import sqlite3
import threading
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator

logger = logging.getLogger(__name__)

SCHEMA_VERSION = 3
BUSY_TIMEOUT_MS = 5000

_SCHEMA_V2 = """
CREATE TABLE IF NOT EXISTS callers (
    phone_hash TEXT PRIMARY KEY
);
CREATE TABLE IF NOT EXISTS sessions (
    phone_hash TEXT PRIMARY KEY REFERENCES callers (phone_hash),
    record     TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS memories (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    phone_hash TEXT NOT NULL REFERENCES callers (phone_hash),
    fact       TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS memories_phone_hash ON memories (phone_hash, id);
CREATE TABLE IF NOT EXISTS notes (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp  REAL NOT NULL,
    note       TEXT NOT NULL,
    phone_hash TEXT REFERENCES callers (phone_hash)
);
CREATE INDEX IF NOT EXISTS notes_phone_hash ON notes (phone_hash, id);
CREATE TABLE IF NOT EXISTS meta (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
"""

_FTS_SCHEMA = """
CREATE VIRTUAL TABLE IF NOT EXISTS memories_fts USING fts5(
    fact, content='memories', content_rowid='id'
);
CREATE VIRTUAL TABLE IF NOT EXISTS notes_fts USING fts5(
    note, content='notes', content_rowid='id'
);
CREATE TRIGGER IF NOT EXISTS memories_ai AFTER INSERT ON memories BEGIN
    INSERT INTO memories_fts (rowid, fact) VALUES (new.id, new.fact);
END;
CREATE TRIGGER IF NOT EXISTS memories_ad AFTER DELETE ON memories BEGIN
    INSERT INTO memories_fts (memories_fts, rowid, fact) VALUES ('delete', old.id, old.fact);
END;
CREATE TRIGGER IF NOT EXISTS memories_au AFTER UPDATE ON memories BEGIN
    INSERT INTO memories_fts (memories_fts, rowid, fact) VALUES ('delete', old.id, old.fact);
    INSERT INTO memories_fts (rowid, fact) VALUES (new.id, new.fact);
END;
CREATE TRIGGER IF NOT EXISTS notes_ai AFTER INSERT ON notes BEGIN
    INSERT INTO notes_fts (rowid, note) VALUES (new.id, new.note);
END;
CREATE TRIGGER IF NOT EXISTS notes_ad AFTER DELETE ON notes BEGIN
    INSERT INTO notes_fts (notes_fts, rowid, note) VALUES ('delete', old.id, old.note);
END;
CREATE TRIGGER IF NOT EXISTS notes_au AFTER UPDATE ON notes BEGIN
    INSERT INTO notes_fts (notes_fts, rowid, note) VALUES ('delete', old.id, old.note);
    INSERT INTO notes_fts (rowid, note) VALUES (new.id, new.note);
END;
"""


class StorageError(RuntimeError):
    """The database could not be read or written, so the change was not saved."""


# ── Connection management ───────────────────────────────────────────────────

_conn_lock = threading.RLock()
_conn: sqlite3.Connection | None = None
_conn_path: Path | None = None


def _table_exists(conn: sqlite3.Connection, name: str) -> bool:
    return bool(
        conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?", (name,)
        ).fetchone()
    )


def _fts5_available(conn: sqlite3.Connection) -> bool:
    try:
        conn.execute("CREATE VIRTUAL TABLE temp.fts5_probe USING fts5(x)")
        conn.execute("DROP TABLE temp.fts5_probe")
    except sqlite3.Error:
        return False
    return True


def _migrate_to_v2(conn: sqlite3.Connection) -> None:
    """Move a v1 database (no callers table, no foreign keys) to schema v2.

    Rebuilds sessions/memories/notes with foreign keys into a backfilled
    ``callers`` table. Runs with ``foreign_keys=OFF`` (the connection has not
    enabled them yet) as SQLite requires for table rebuilds.
    """
    if not _table_exists(conn, "sessions") or _table_exists(conn, "callers"):
        return  # Fresh database: the v2 CREATE statements cover it.
    logger.info("Migrating database to schema v2 (callers table, foreign keys, FTS5)")
    # One explicit transaction: in autocommit mode each DDL statement would
    # otherwise commit on its own, and a crash mid-rebuild could strand rows in
    # the staging tables. SQLite DDL is transactional, so an interrupted
    # migration rolls back wholesale and simply re-runs on the next startup.
    conn.executescript(
        """
        BEGIN IMMEDIATE;
        CREATE TABLE IF NOT EXISTS callers (
            phone_hash TEXT PRIMARY KEY
        );
        INSERT OR IGNORE INTO callers (phone_hash)
            SELECT DISTINCT phone_hash FROM sessions;
        INSERT OR IGNORE INTO callers (phone_hash)
            SELECT DISTINCT phone_hash FROM memories;
        INSERT OR IGNORE INTO callers (phone_hash)
            SELECT DISTINCT phone_hash FROM notes WHERE phone_hash IS NOT NULL;

        CREATE TABLE sessions_new (
            phone_hash TEXT PRIMARY KEY REFERENCES callers (phone_hash),
            record     TEXT NOT NULL
        );
        INSERT INTO sessions_new SELECT phone_hash, record FROM sessions;
        DROP TABLE sessions;
        ALTER TABLE sessions_new RENAME TO sessions;

        CREATE TABLE memories_new (
            id         INTEGER PRIMARY KEY AUTOINCREMENT,
            phone_hash TEXT NOT NULL REFERENCES callers (phone_hash),
            fact       TEXT NOT NULL
        );
        INSERT INTO memories_new (id, phone_hash, fact)
            SELECT id, phone_hash, fact FROM memories;
        DROP TABLE memories;
        ALTER TABLE memories_new RENAME TO memories;
        CREATE INDEX IF NOT EXISTS memories_phone_hash ON memories (phone_hash, id);

        CREATE TABLE notes_new (
            id         INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp  REAL NOT NULL,
            note       TEXT NOT NULL,
            phone_hash TEXT REFERENCES callers (phone_hash)
        );
        INSERT INTO notes_new (id, timestamp, note, phone_hash)
            SELECT id, timestamp, note, phone_hash FROM notes;
        DROP TABLE notes;
        ALTER TABLE notes_new RENAME TO notes;
        CREATE INDEX IF NOT EXISTS notes_phone_hash ON notes (phone_hash, id);
        COMMIT;
        """
    )


def _migrate_to_v3(conn: sqlite3.Connection) -> None:
    conn.execute("BEGIN IMMEDIATE")
    try:
        for table in ("memories", "notes"):
            columns = {column[1] for column in conn.execute(f"PRAGMA table_info({table})")}
            if "pii_verdict" not in columns:
                conn.execute(f"ALTER TABLE {table} ADD COLUMN pii_verdict TEXT")
        conn.commit()
    except BaseException:
        conn.rollback()
        raise


def _open_connection(path: Path) -> sqlite3.Connection:
    path.parent.mkdir(parents=True, exist_ok=True)
    # Create the file owner-only; SQLite gives the -wal and -shm files the same mode.
    os.close(os.open(path, os.O_RDWR | os.O_CREAT, 0o600))
    os.chmod(path, 0o600)
    conn = sqlite3.connect(
        path,
        timeout=BUSY_TIMEOUT_MS / 1000,
        isolation_level=None,
        check_same_thread=False,
    )
    try:
        conn.execute(f"PRAGMA busy_timeout = {BUSY_TIMEOUT_MS}")
        mode = conn.execute("PRAGMA journal_mode = WAL").fetchone()[0]
        if str(mode).lower() != "wal":
            raise StorageError(f"{path} could not be switched to WAL mode (got {mode!r})")
        conn.execute("PRAGMA synchronous = FULL")
        # Overwrite freed space so replaced plaintext doesn't linger in the file.
        conn.execute("PRAGMA secure_delete = ON")
        _migrate_to_v2(conn)
        conn.executescript(_SCHEMA_V2)
        _migrate_to_v3(conn)
        if _fts5_available(conn):
            conn.executescript(_FTS_SCHEMA)
            if _table_exists(conn, "memories"):
                # Backfill rows written before the index existed (no-op when in sync).
                conn.execute("INSERT INTO memories_fts (memories_fts) VALUES ('rebuild')")
                conn.execute("INSERT INTO notes_fts (notes_fts) VALUES ('rebuild')")
        else:
            # A database created on a host with FTS5 carries triggers that write to
            # the FTS virtual tables. Without the module every memory/note write
            # would fail, so drop the triggers (DROP TRIGGER needs no FTS support).
            for trigger in (
                "memories_ai", "memories_ad", "memories_au",
                "notes_ai", "notes_ad", "notes_au",
            ):
                conn.execute(f"DROP TRIGGER IF EXISTS {trigger}")
            logger.warning("SQLite FTS5 is not available; falling back to scan search")
        conn.execute("PRAGMA foreign_keys = ON")
        conn.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")
    except BaseException:
        conn.close()
        raise
    return conn


def connection(path: Path) -> sqlite3.Connection:
    """Return the shared connection for *path*, opening it if needed."""
    global _conn, _conn_path  # noqa: PLW0603
    if _conn is not None and _conn_path == path:
        return _conn
    close_db()
    _conn = _open_connection(path)
    _conn_path = path
    return _conn


def close_db() -> None:
    """Close the shared connection, if one is open."""
    global _conn, _conn_path  # noqa: PLW0603
    with _conn_lock:
        if _conn is not None:
            _conn.close()
        _conn = None
        _conn_path = None


@contextmanager
def transaction(path: Path) -> Iterator[sqlite3.Connection]:
    """Run a write transaction on the shared connection.

    ``BEGIN IMMEDIATE`` takes the write lock up front, so a read-modify-write
    never races another process; the thread lock serializes this process's
    callers on the one connection. Any SQLite failure is raised as
    ``StorageError`` and the transaction is rolled back.
    """
    with _conn_lock:
        try:
            conn = connection(path)
            conn.execute("BEGIN IMMEDIATE")
        except (sqlite3.Error, OSError) as exc:
            raise StorageError(f"Failed to open {path}: {exc}") from exc
        try:
            yield conn
            conn.execute("COMMIT")
        except BaseException as exc:
            try:
                conn.execute("ROLLBACK")
            except sqlite3.Error:
                pass
            if isinstance(exc, sqlite3.Error):
                raise StorageError(f"Failed to write {path}: {exc}") from exc
            if isinstance(exc, (AttributeError, KeyError, TypeError, ValueError)):
                raise StorageError(f"{path} has a malformed record: {exc!r}") from exc
            raise


def query(path: Path, sql: str, params: tuple = ()) -> list[tuple]:
    with _conn_lock:
        try:
            return connection(path).execute(sql, params).fetchall()
        except (sqlite3.Error, OSError) as exc:
            raise StorageError(f"Failed to read {path}: {exc}") from exc


def lock() -> threading.RLock:
    """The connection lock, for operations that must not interleave (backup, checkpoint)."""
    return _conn_lock


# ── Callers ─────────────────────────────────────────────────────────────────


def ensure_caller(conn: sqlite3.Connection, phone_hash: str) -> None:
    """Upsert the caller row so memories/notes/session foreign keys always hold.

    Only the hash is stored: activity timestamps would leak caller behavior to
    anyone holding a copy of the database, encrypted or not.
    """
    if phone_hash is None:
        return
    conn.execute("INSERT OR IGNORE INTO callers (phone_hash) VALUES (?)", (phone_hash,))


# ── Full-text search ────────────────────────────────────────────────────────

_TOKEN_RE = re.compile(r"\w+", re.UNICODE)


def fts_tokens(text: str) -> list[str]:
    """Extract searchable tokens from arbitrary user input.

    Everything FTS5 treats as query syntax (quotes, parentheses, ``AND`` /
    ``OR`` / ``NOT`` / ``NEAR``, ``*``, ``^``, column filters with ``:``) is
    stripped, so the result can never raise ``sqlite3.OperationalError`` or
    change the query's meaning. Returns an empty list when nothing searchable
    remains.
    """
    return _TOKEN_RE.findall(text or "")


def sanitize_fts_query(text: str) -> str | None:
    """Build a safe FTS5 MATCH expression from arbitrary user input.

    Each token is double-quoted (internal quotes doubled), which makes FTS5
    treat it as a literal phrase; tokens are OR'd so any of them can match.
    Returns ``None`` when there is nothing searchable.
    """
    tokens = fts_tokens(text)
    if not tokens:
        return None
    return " OR ".join('"' + token.replace('"', '""') + '"' for token in tokens)


def fts_enabled(path: Path) -> bool:
    """Whether the open database has FTS5 search tables."""
    try:
        conn = connection(path)
    except StorageError:
        return False
    return (
        _fts5_available(conn)
        and _table_exists(conn, "memories_fts")
        and _table_exists(conn, "notes_fts")
    )


def fts_search_memories(
    path: Path, match: str, phone_hash: str | None = None, limit: int = 20
) -> list[tuple]:
    """FTS5 keyword search over stored facts. Returns (id, phone_hash, fact) rows.

    Caller-scoped when *phone_hash* is given. *match* must come from
    ``sanitize_fts_query`` — never pass raw user input.
    """
    if phone_hash is None:
        sql = (
            "SELECT m.id, m.phone_hash, m.fact FROM memories m "
            "JOIN memories_fts f ON f.rowid = m.id "
            "WHERE memories_fts MATCH ? ORDER BY rank LIMIT ?"
        )
        return query(path, sql, (match, limit))
    sql = (
        "SELECT m.id, m.phone_hash, m.fact FROM memories m "
        "JOIN memories_fts f ON f.rowid = m.id "
        "WHERE memories_fts MATCH ? AND m.phone_hash = ? ORDER BY rank LIMIT ?"
    )
    return query(path, sql, (match, phone_hash, limit))


def fts_search_notes(
    path: Path, match: str, phone_hash: str | None = None, limit: int = 20
) -> list[tuple]:
    """FTS5 keyword search over stored notes. Returns (id, timestamp, note, phone_hash).

    Caller-scoped searches include global notes (``phone_hash IS NULL``),
    matching ``get_notes`` semantics. *match* must come from
    ``sanitize_fts_query``.
    """
    if phone_hash is None:
        sql = (
            "SELECT n.id, n.timestamp, n.note, n.phone_hash FROM notes n "
            "JOIN notes_fts f ON f.rowid = n.id "
            "WHERE notes_fts MATCH ? ORDER BY rank LIMIT ?"
        )
        return query(path, sql, (match, limit))
    sql = (
        "SELECT n.id, n.timestamp, n.note, n.phone_hash FROM notes n "
        "JOIN notes_fts f ON f.rowid = n.id "
        "WHERE notes_fts MATCH ? AND (n.phone_hash = ? OR n.phone_hash IS NULL) "
        "ORDER BY rank LIMIT ?"
    )
    return query(path, sql, (match, phone_hash, limit))
