"""Shared SQLite store: alerts, what ties them together (radar.ties), and a namespaced key/value table for plugin
state."""
from __future__ import annotations

import json
import sqlite3
import threading
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

SCHEMA = """
CREATE TABLE IF NOT EXISTS alerts (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    key            TEXT NOT NULL UNIQUE,
    plugin_id      TEXT NOT NULL,
    rule_id        TEXT NOT NULL DEFAULT '',
    severity       INTEGER NOT NULL,
    title          TEXT NOT NULL,
    summary        TEXT NOT NULL DEFAULT '',
    recommendation TEXT NOT NULL DEFAULT '',
    fields         TEXT NOT NULL DEFAULT '{}',
    evidence       TEXT NOT NULL DEFAULT '[]',
    links          TEXT NOT NULL DEFAULT '[]',
    occurred_at    TEXT,
    first_seen     TEXT NOT NULL,
    last_seen      TEXT NOT NULL,
    status         TEXT NOT NULL,
    snooze_until   TEXT,
    dismissed_at   TEXT,
    score          INTEGER NOT NULL DEFAULT 0,
    factors        TEXT NOT NULL DEFAULT '[]',
    seen_at        TEXT,
    subjects       TEXT NOT NULL DEFAULT '[]',
    signal         TEXT NOT NULL DEFAULT '',
    -- when the alert last changed in a way the user sees (radar.alerts: its level, score, texts, fields, evidence,
    -- status) - last_seen is when a scan last found it, also as it was. NULL: not known (a row an earlier version
    -- wrote after this one): last_seen stands for it
    changed_at     TEXT
);
CREATE INDEX IF NOT EXISTS ix_alerts_status ON alerts(status);
-- what each finding saw that can tie it to another (radar.plugin_api.ProofKey): only ever added to, removed only
-- together with its alert. ``at``: '' when the finding did not say when
CREATE TABLE IF NOT EXISTS alert_keys (
    alert_key TEXT NOT NULL,
    kind      TEXT NOT NULL,
    value     TEXT NOT NULL,
    at        TEXT NOT NULL DEFAULT '',
    own       INTEGER NOT NULL DEFAULT 0,
    source    TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (alert_key, kind, value, at)
);
CREATE INDEX IF NOT EXISTS ix_alert_keys_value ON alert_keys(kind, value);
-- "alert_key follows on from earlier_key" (radar.ties): written once, never changed while both alerts exist
CREATE TABLE IF NOT EXISTS alert_ties (
    alert_key   TEXT NOT NULL,
    earlier_key TEXT NOT NULL,
    kind        TEXT NOT NULL,
    value       TEXT NOT NULL DEFAULT '',
    text        TEXT NOT NULL DEFAULT '',
    made_at     TEXT NOT NULL,
    PRIMARY KEY (alert_key, earlier_key)
);
CREATE INDEX IF NOT EXISTS ix_alert_ties_earlier ON alert_ties(earlier_key);
CREATE TABLE IF NOT EXISTS kv (
    namespace TEXT NOT NULL,
    key       TEXT NOT NULL,
    value     TEXT NOT NULL,
    PRIMARY KEY (namespace, key)
);
"""

TIES_SINCE = "ties_since"  # kv, namespace "core": when a database of an earlier version got the tie tables
# kv, namespace "core": when a database of a version before 1.0.15 was first opened by this one ("" for a database this
# version made) - what was linked before it was told then (radar.alerts.TOLD_FIELD) ...
TOLD_SINCE = "told_since"
# ... and, until the alert store fitted them once (radar.ties.refit), that its scores were cut at 0 and 100 and their
# lines were not
SCORES_TO_FIT = "scores_to_fit"


class Store:
    def __init__(self, path: Path | str):
        self._lock = threading.RLock()
        self._depth = 0  # transactions open (see transaction)
        self._undone: list[Callable[[], None]] = []  # told when what was written is undone (on_rollback)
        self._conn = sqlite3.connect(str(path), check_same_thread=False, timeout=30)
        self._conn.row_factory = sqlite3.Row
        with self._lock:
            if str(path) != ":memory:":
                self._conn.execute("PRAGMA journal_mode=WAL")
            tables = {r[0] for r in self._conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            self._conn.executescript(SCHEMA)
            if "alerts" in tables and "alert_ties" not in tables:
                # a database of a version before ties (radar.ties): the moment it got them is written down once -
                # alerts about what happened before it are tied and rated, but not brought back as reminders
                self._conn.execute("INSERT OR IGNORE INTO kv(namespace, key, value) VALUES('core', ?, ?)",
                                   (TIES_SINCE, json.dumps(datetime.now(timezone.utc).isoformat())))
            if self._conn.execute("SELECT 1 FROM kv WHERE namespace='core' AND key=?", (TOLD_SINCE,)).fetchone() is None:
                earlier = "alerts" in tables
                self._conn.execute("INSERT INTO kv(namespace, key, value) VALUES('core', ?, ?)",
                                   (TOLD_SINCE, json.dumps(datetime.now(timezone.utc).isoformat() if earlier else "")))
                if earlier:
                    self._conn.execute("INSERT OR IGNORE INTO kv(namespace, key, value) VALUES('core', ?, 'true')",
                                       (SCORES_TO_FIT,))
            columns = {r[1] for r in self._conn.execute("PRAGMA table_info(alerts)")}
            for name, decl in (("score", "INTEGER NOT NULL DEFAULT 0"), ("factors", "TEXT NOT NULL DEFAULT '[]'"),
                               ("seen_at", "TEXT"), ("subjects", "TEXT NOT NULL DEFAULT '[]'"),
                               ("signal", "TEXT NOT NULL DEFAULT ''"), ("changed_at", "TEXT")):
                if name not in columns:  # migrate databases created by older versions
                    self._conn.execute(f"ALTER TABLE alerts ADD COLUMN {name} {decl}")
                    if name == "seen_at":  # reminders that existed before this version count as already seen
                        self._conn.execute("UPDATE alerts SET seen_at=first_seen")
                    if name == "changed_at":  # not known: an earlier version counted "unchanged" from the last finding
                        self._conn.execute("UPDATE alerts SET changed_at=last_seen")
            self._conn.commit()

    def execute(self, sql: str, params: tuple | dict = ()) -> int:
        with self._lock:
            cur = self._conn.execute(sql, params)
            if not self._depth:
                self._end(True)
            return cur.lastrowid if sql.lstrip().upper().startswith("INSERT") else cur.rowcount

    def execute_many(self, sql: str, rows: list[tuple]) -> int:
        """One statement for many rows, in one transaction. Returns the number of rows changed."""
        if not rows:
            return 0
        with self._lock:
            cur = self._conn.executemany(sql, rows)
            if not self._depth:
                self._end(True)
            return cur.rowcount

    @contextmanager
    def transaction(self):
        """What belongs together is written together: the statements inside are written all at once at the end - or,
        when something fails in between (RADAR stopped, the store closed) or the save at the end fails (a full disk at
        that moment), none of them. (The store waits for the others meanwhile: keep it short.)"""
        with self._lock:
            self._depth += 1
            done = False
            try:
                yield
                done = True
            finally:
                self._depth -= 1
                if not self._depth:
                    self._end(done)

    def on_rollback(self, listener: Callable[[], None]) -> None:
        """``listener`` is called whenever what was written is undone - a transaction that failed, or a save that did
        - whoever's transaction it was: what keeps something of the store in memory reads it again then. (Called with
        the store's lock held: it must not wait for anything.)"""
        self._undone.append(listener)

    def _end(self, done: bool) -> None:
        """The outermost transaction ends (the lock held): saved (``done``) - or undone. A save that fails undoes it as
        well: SQLite may have rolled it back itself (a full disk) or left it open (a busy database) - left open, it would
        be saved with whatever is written next."""
        if done:
            try:
                self._conn.commit()
                return
            except BaseException:
                self._undo()
                raise
        self._undo()

    def _undo(self) -> None:
        """Roll back what is not saved (nothing, where SQLite did already) - and tell those who keep something of the
        store in memory (on_rollback)."""
        try:
            self._conn.rollback()
        finally:
            for listener in list(self._undone):
                listener()

    def query(self, sql: str, params: tuple | dict = ()) -> list[sqlite3.Row]:
        with self._lock:
            return list(self._conn.execute(sql, params))

    def query_one(self, sql: str, params: tuple | dict = ()) -> sqlite3.Row | None:
        rows = self.query(sql, params)
        return rows[0] if rows else None

    def changes(self) -> int:
        """How many rows were written so far (all writes go through this connection): when it moved, something
        changed."""
        with self._lock:
            return self._conn.total_changes

    def kv_get(self, namespace: str, key: str, default: Any = None) -> Any:
        row = self.query_one("SELECT value FROM kv WHERE namespace=? AND key=?", (namespace, key))
        return json.loads(row["value"]) if row else default

    def kv_set(self, namespace: str, key: str, value: Any) -> None:
        self.execute(
            "INSERT INTO kv(namespace, key, value) VALUES(?,?,?) "
            "ON CONFLICT(namespace, key) DO UPDATE SET value=excluded.value",
            (namespace, key, json.dumps(value)),
        )

    def kv_delete(self, namespace: str, key: str | None = None) -> None:
        if key is None:
            self.execute("DELETE FROM kv WHERE namespace=?", (namespace,))
        else:
            self.execute("DELETE FROM kv WHERE namespace=? AND key=?", (namespace, key))

    def close(self) -> None:
        with self._lock:
            self._conn.close()
