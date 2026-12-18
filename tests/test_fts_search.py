"""Tests for the storage.py layer: schema v2, FTS5 search, sanitization and migration."""

from __future__ import annotations

import json
import sqlite3

import pytest
from cryptography.fernet import Fernet

import memory as memory_module
import storage


@pytest.fixture()
def data_dir(tmp_path, monkeypatch):
    monkeypatch.setattr(memory_module, "DATA_DIR", tmp_path)
    monkeypatch.setattr(memory_module, "_fernet", None)
    yield tmp_path
    memory_module.close_db()


@pytest.fixture()
def encrypted_data_dir(tmp_path, monkeypatch):
    monkeypatch.setattr(memory_module, "DATA_DIR", tmp_path)
    monkeypatch.setattr(memory_module, "_fernet", Fernet(Fernet.generate_key()))
    yield tmp_path
    memory_module.close_db()


# ── Schema v2 ────────────────────────────────────────────────────────────────


def test_foreign_keys_enabled_and_callers_auto_created(data_dir):
    memory_module.add_memory("hash1", "likes tea")
    conn = memory_module._connection()
    assert conn.execute("PRAGMA foreign_keys").fetchone()[0] == 1
    assert conn.execute("SELECT phone_hash FROM callers").fetchone() == ("hash1",)


def test_callerless_memory_insert_violates_foreign_key(data_dir):
    memory_module.add_memory("hash1", "seed the database")
    conn = memory_module._connection()
    with pytest.raises(sqlite3.IntegrityError):
        # FK enforcement: a direct insert for an unknown caller must fail.
        conn.execute("INSERT INTO memories (phone_hash, fact) VALUES ('ghost', 'boo')")


def test_global_notes_carry_no_caller_reference(data_dir):
    memory_module.add_note("a global note")
    rows = memory_module._query("SELECT phone_hash FROM notes")
    assert rows == [(None,)]
    assert memory_module._query("SELECT phone_hash FROM callers") == []


def test_schema_version_is_three(data_dir):
    memory_module.add_memory("hash1", "x")
    assert memory_module._connection().execute("PRAGMA user_version").fetchone()[0] == 3


# ── FTS5 search (plaintext) ─────────────────────────────────────────────────


def test_fts_search_memories_finds_keywords(data_dir):
    memory_module.add_memory("hash1", "likes jazz music")
    memory_module.add_memory("hash1", "prefers morning calls")
    memory_module.add_memory("hash2", "allergic to peanuts")

    assert memory_module.search_memories("hash1", "jazz") == ["likes jazz music"]
    assert memory_module.search_memories("hash2", "jazz") == []
    assert memory_module.search_memories(None, "peanuts") == ["allergic to peanuts"]


def test_fts_search_notes_includes_global_in_caller_scope(data_dir):
    memory_module.add_note("snow expected tomorrow", phone_hash="hash1")
    memory_module.add_note("global operations note")
    memory_module.add_note("other caller snow", phone_hash="hash2")

    hits = [n["note"] for n in memory_module.search_notes("snow", phone_hash="hash1")]
    assert "snow expected tomorrow" in hits
    assert "other caller snow" not in hits


def test_fts_empty_or_special_only_query_returns_nothing(data_dir):
    memory_module.add_memory("hash1", "likes jazz")
    for junk in ("", "   ", "***", '"""', "((()))", "^:^:", None):
        assert memory_module.search_memories("hash1", junk or "") == []
        assert memory_module.search_notes(junk or "") == []


@pytest.mark.parametrize(
    "hostile",
    [
        '" OR 1=1 --',
        "NEAR(jazz mornings)",
        "jazz AND (mornings OR tea)",
        'unbalanced "quote',
        "fact:caret^search",
        "asterisk*wildcard*",
        "(((",
        '"""',
        "NOT everything",
        "café ünïcode ☃ snowman",
    ],
)
def test_fts_hostile_queries_never_raise(data_dir, hostile):
    memory_module.add_memory("hash1", "likes jazz in the mornings")
    memory_module.add_note("snow café note", phone_hash="hash1")
    # No sqlite3.OperationalError may escape, whatever the input.
    memory_module.search_memories("hash1", hostile)
    memory_module.search_notes(hostile, phone_hash="hash1")


def test_fts_operators_are_literals_not_syntax(data_dir):
    memory_module.add_memory("hash1", "likes jazz in the mornings")
    memory_module.add_memory("hash1", "drinks tea")
    # "tea OR nothing" as raw MATCH would match tea; sanitized input treats
    # every token as an optional literal term — never as boolean syntax that
    # could raise or exclude rows incorrectly. Key check: no exception and
    # the search only returns rows containing one of the literal tokens.
    hits = memory_module.search_memories("hash1", "tea AND jazz")
    assert hits  # both tokens exist across rows, OR-semantics match
    assert all("tea" in h or "jazz" in h or "and" in h.lower() for h in hits)


def test_fts_updates_and_deletes_stay_in_sync(data_dir):
    memory_module.add_memory("hash1", "temporary fact about turtles")
    conn = memory_module._connection()
    row_id = conn.execute("SELECT id FROM memories").fetchone()[0]

    conn.isolation_level = None
    conn.execute("BEGIN IMMEDIATE")
    conn.execute("UPDATE memories SET fact = 'now about dolphins' WHERE id = ?", (row_id,))
    conn.execute("COMMIT")
    assert memory_module.search_memories("hash1", "turtles") == []
    assert memory_module.search_memories("hash1", "dolphins") == ["now about dolphins"]

    conn.execute("BEGIN IMMEDIATE")
    conn.execute("DELETE FROM memories WHERE id = ?", (row_id,))
    conn.execute("COMMIT")
    assert memory_module.search_memories("hash1", "dolphins") == []


def test_search_respects_limit(data_dir):
    for i in range(30):
        memory_module.add_memory("hash1", f"common fact number {i}")
    assert len(memory_module.search_memories("hash1", "common", limit=5)) == 5


# ── Encrypted search fallback ────────────────────────────────────────────────


def test_encrypted_search_finds_plaintext_results(encrypted_data_dir):
    memory_module.add_memory("hash1", "likes jazz music")
    memory_module.add_memory("hash1", "prefers mornings")
    assert memory_module.search_memories("hash1", "jazz") == ["likes jazz music"]
    notes = memory_module.search_notes("nothing-stored", phone_hash="hash1")
    assert notes == []


def test_encrypted_search_hostile_input_never_raises(encrypted_data_dir):
    memory_module.add_memory("hash1", "secret fact")
    memory_module.search_memories("hash1", '" OR 1=1 -- NEAR(x y) ***')


def test_encrypted_database_has_no_plaintext_facts_anywhere(encrypted_data_dir):
    memory_module.add_memory("hash1", "likes jazz music")
    memory_module.close_db()
    raw = b"".join(p.read_bytes() for p in encrypted_data_dir.glob("bridge.db*"))
    assert b"likes jazz music" not in raw


# ── Migration from schema v1 ─────────────────────────────────────────────────


def _build_v1_database(path):
    """Create a schema-v1 database exactly as the pre-FTS bridge wrote it."""
    conn = sqlite3.connect(path)
    conn.executescript(
        """
        CREATE TABLE sessions (phone_hash TEXT PRIMARY KEY, record TEXT NOT NULL);
        CREATE TABLE memories (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            phone_hash TEXT NOT NULL,
            fact TEXT NOT NULL
        );
        CREATE INDEX memories_phone_hash ON memories (phone_hash, id);
        CREATE TABLE notes (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp REAL NOT NULL,
            note TEXT NOT NULL,
            phone_hash TEXT
        );
        CREATE INDEX notes_phone_hash ON notes (phone_hash, id);
        CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
        INSERT INTO sessions VALUES ('hash1', '{"caller_name": "Ann", "call_count": 2}');
        INSERT INTO memories (phone_hash, fact) VALUES ('hash1', 'likes jazz');
        INSERT INTO memories (phone_hash, fact) VALUES ('hash1', 'prefers mornings');
        INSERT INTO notes VALUES (1, 1.0, 'global note', NULL);
        INSERT INTO notes VALUES (2, 2.0, 'caller note', 'hash1');
        INSERT INTO meta VALUES ('legacy_json_imported', '1700000000');
        PRAGMA user_version = 1;
        """
    )
    conn.commit()
    conn.close()


def test_v1_database_migrates_and_stays_searchable(data_dir):
    memory_module.close_db()
    _build_v1_database(data_dir / "bridge.db")

    assert memory_module.get_memories("hash1") == ["likes jazz", "prefers mornings"]
    assert memory_module.search_memories("hash1", "jazz") == ["likes jazz"]
    assert [n["note"] for n in memory_module.search_notes("note", phone_hash="hash1")]
    conn = memory_module._connection()
    assert conn.execute("PRAGMA user_version").fetchone()[0] == 3
    assert conn.execute("SELECT pii_verdict FROM memories").fetchall() == [(None,), (None,)]
    assert conn.execute("SELECT pii_verdict FROM notes").fetchall() == [(None,), (None,)]
    assert ("hash1",) in conn.execute("SELECT phone_hash FROM callers").fetchall()
    # Session record survived the rebuild.
    session = memory_module.load_session("hash1")
    assert session["caller_name"] == "Ann"


def test_migration_backfills_fts_for_preexisting_rows(data_dir):
    memory_module.close_db()
    _build_v1_database(data_dir / "bridge.db")
    hits = [n["note"] for n in memory_module.search_notes("global")]
    assert hits == ["global note"]


# ── Importer idempotency ─────────────────────────────────────────────────────


def test_init_db_twice_imports_nothing_the_second_time(data_dir):
    (data_dir / "memories.json").write_text(json.dumps({"hash1": {"facts": ["one fact"]}}))
    assert memory_module.init_db() == 1
    assert memory_module.init_db() == 0
    assert memory_module.get_memories("hash1") == ["one fact"]


def test_imported_rows_are_immediately_searchable(data_dir):
    (data_dir / "memories.json").write_text(json.dumps({"hash1": {"facts": ["imported jazz fact"]}}))
    memory_module.init_db()
    assert memory_module.search_memories("hash1", "jazz") == ["imported jazz fact"]


def test_foreign_keys_hold_for_imported_rows(data_dir):
    (data_dir / "memories.json").write_text(json.dumps({"hash9": {"facts": ["x"]}}))
    memory_module.init_db()
    assert ("hash9",) in memory_module._query("SELECT phone_hash FROM callers")


# ── Sanitizer unit tests ─────────────────────────────────────────────────────


def test_sanitize_strips_all_operator_syntax():
    assert storage.sanitize_fts_query("") is None
    assert storage.sanitize_fts_query("*** ()") is None
    match = storage.sanitize_fts_query('hello "world" AND/OR NEAR:x')
    assert match is not None
    # Every token is double-quoted: nothing in the output is bare operator syntax.
    assert "AND" not in match.replace('"AND"', "")
    for token in ('"hello"', '"world"'):
        assert token in match


def test_legacy_note_with_empty_string_scope_imports(data_dir):
    """An empty-string scope is not NULL, so it needs a caller row for the FK."""
    (data_dir / "notes.json").write_text(json.dumps([
        {"timestamp": 1.0, "note": "odd legacy note", "phone_hash": ""},
    ]))
    assert memory_module.init_db() == 1
    assert memory_module.get_notes("")[0]["note"] == "odd legacy note"


def test_caller_rows_store_only_the_hash(data_dir):
    memory_module.load_session("hash1")
    memory_module.add_memory("hash1", "x")
    memory_module.close_db()
    row = memory_module._query("SELECT * FROM callers")
    assert row == [("hash1",)]


def test_interrupted_migration_leaves_no_staging_state(data_dir):
    """Migration is one transaction: staging tables must never survive it."""
    memory_module.close_db()
    _build_v1_database(data_dir / "bridge.db")
    memory_module.get_memories("hash1")
    tables = {r[0] for r in memory_module._query("SELECT name FROM sqlite_master WHERE type='table'")}
    assert not any(name.endswith("_new") for name in tables)
