"""Local sign-in history (SQLite) used for baselines, windowed detections and risk scoring."""
from __future__ import annotations

import json
import logging
import sqlite3
from collections import Counter
from dataclasses import replace
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable, Sequence

from . import netintel
from .models import AccountChange, SignIn

log = logging.getLogger(__name__)


def profile_values(s: SignIn) -> list[tuple[str, str]]:
    """(kind, value) pairs remembered per user for successful sign-ins (30 days, all sign-in types)."""
    pairs = [("asn", str(s.asn) if s.asn else ""), ("device", s.device_id), ("client", s.client),
             ("anonday", anon_day(s)), ("ip", s.ip), ("app", s.app), ("proto", (s.client_app or "").lower()),
             ("country", s.country), ("mfadev", s.mfa_device_id), ("appnet", app_network(s))]
    return [(k, v) for k, v in pairs if v]


def app_network(s: SignIn) -> str:
    """'application|network' for applications that are not Microsoft's own: an application that signs in for several
    accounts from one cloud network is its own server, not anybody's device (see SignInHistory.app_network_users)."""
    if not (s.app_id and s.asn and s.app_owner_tenant) or s.app_owner_tenant in netintel.MICROSOFT_TENANTS:
        return ""
    return f"{s.app_id}|{s.asn}"


def anon_day(s: SignIn) -> str:
    """Local date if the sign-in went through an anonymizing network (Entra flag or known VPN/hosting ASN)."""
    known = netintel.asn_info(s.asn)
    if any(e.lower() == "anonymizedipaddress" for e in s.risk_events) or (known and known[1] != "cloud"):
        return s.created.astimezone().strftime("%Y-%m-%d")
    return ""

#: what the key of a sign-in gets when its id is already taken by its twin from the other feed (see add)
TWIN = {True: "|i", False: "|n"}
_DETAIL_FIELDS = ("upn", "user_name", "asn", "country", "city", "device_id", "auth_methods", "session_id")


def _detail(s: SignIn) -> int:
    """How complete a record is (a preliminary Entra record lacks UPN, network, location ...)."""
    return sum(1 for f in _DETAIL_FIELDS if getattr(s, f))


def _complete(s: SignIn) -> bool:
    """Not a preliminary record: user, country and network are filled in."""
    return bool(s.upn or not s.user_id) and bool(s.country) and bool(s.asn)


_RISK_LEVELS = {"low": 1, "medium": 2, "high": 3}


def _risk(s: SignIn) -> int:
    """How risky Entra ID Protection rates a sign-in (0: not at all; a compromise it confirmed is above high)."""
    return 4 if s.risk_state == "confirmedCompromised" else max(_RISK_LEVELS.get(s.risk_during, 0),
                                                                 _RISK_LEVELS.get(s.risk_aggregated, 0))


def _risk_rose(before: SignIn, now: SignIn) -> bool:
    """Entra rated the sign-in riskier than when it was stored, or found something more in it."""
    return _risk(now) > _risk(before) or bool(set(now.risk_events) - set(before.risk_events))


def _row(s: SignIn) -> tuple:
    return (s.id, s.created.timestamp(), s.user_id, s.ip, s.country, s.error_code, int(s.interactive),
            int(s.lat is not None and s.lon is not None), s.asn, s.device_id, s.session_id, s.app_id, s.to_json())


SCHEMA_VERSION = 5
SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS signins (
    id          TEXT PRIMARY KEY,
    ts          REAL NOT NULL,
    user_id     TEXT,
    ip          TEXT,
    country     TEXT,
    error_code  INTEGER NOT NULL,
    interactive INTEGER NOT NULL,
    has_geo     INTEGER NOT NULL,
    asn         INTEGER,
    device_id   TEXT,
    session_id  TEXT,
    app_id      TEXT,
    data        TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_signins_ts ON signins(ts);
CREATE INDEX IF NOT EXISTS ix_signins_user ON signins(user_id, ts);
CREATE INDEX IF NOT EXISTS ix_signins_ip ON signins(ip, ts);
CREATE INDEX IF NOT EXISTS ix_signins_session ON signins(session_id);
CREATE INDEX IF NOT EXISTS ix_signins_asn ON signins(asn);
-- compact 30-day profile of successful sign-ins of ALL types (non-interactive rows themselves are kept 3 h)
CREATE TABLE IF NOT EXISTS profile (
    user_id  TEXT NOT NULL,
    kind     TEXT NOT NULL,
    value    TEXT NOT NULL,
    first_ts REAL NOT NULL,
    last_ts  REAL NOT NULL,
    n        INTEGER NOT NULL,
    PRIMARY KEY (user_id, kind, value)
);
CREATE INDEX IF NOT EXISTS ix_profile_value ON profile(kind, value);
-- MFA-method / password changes from the directory audit (see AccountChange); additive, no schema bump needed
CREATE TABLE IF NOT EXISTS changes (
    id       TEXT PRIMARY KEY,
    ts       REAL NOT NULL,
    user_id  TEXT NOT NULL,
    data     TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_changes_ts ON changes(ts);
-- Addresses an attacker demonstrably used (see indicators.py); additive, no schema bump needed
CREATE TABLE IF NOT EXISTS indicators (
    kind     TEXT NOT NULL,
    value    TEXT NOT NULL,
    source   TEXT NOT NULL,
    user_id  TEXT NOT NULL,
    ts       REAL NOT NULL,
    expires  REAL NOT NULL,
    data     TEXT NOT NULL,
    PRIMARY KEY (kind, value, source, user_id)
);
-- Activity record: when each person's device was active from which address, kept for the whole retention time.
-- One row per run of sign-ins (same person, device and address, no pause longer than ACTIVITY_GAP), built from ALL
-- successful sign-ins while they are stored - the background sign-ins themselves are purged after a few hours.
-- ``data`` is the first sign-in of the run (device, network, place). Additive, no schema bump needed.
CREATE TABLE IF NOT EXISTS activity (
    user_id  TEXT NOT NULL,
    device   TEXT NOT NULL,
    ip       TEXT NOT NULL,
    first_ts REAL NOT NULL,
    last_ts  REAL NOT NULL,
    n        INTEGER NOT NULL,
    data     TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_activity_user ON activity(user_id, last_ts);
CREATE INDEX IF NOT EXISTS ix_activity_run ON activity(user_id, device, ip, last_ts);
CREATE INDEX IF NOT EXISTS ix_activity_last ON activity(last_ts);
-- Sign-ins that are stored but not judged yet: marked when they are stored, cleared when the findings of the scan
-- that judged them are in the alert store. A scan that is stopped in between leaves them for the next one.
CREATE TABLE IF NOT EXISTS unjudged (id TEXT PRIMARY KEY, ts REAL NOT NULL);
-- Sign-ins whose traces were taken out of the profile (see forget): never twice.
CREATE TABLE IF NOT EXISTS forgotten (id TEXT PRIMARY KEY, ts REAL NOT NULL);
"""
ACTIVITY_GAP = 2 * 3600  # seconds without a sign-in that end a run of activity


class SignInHistory:
    def __init__(self, path: Path | str, read_only: bool = False):
        """``read_only``: for whoever only reads - a window, the live map. Nothing is written when it opens (no
        upgrade, no bookkeeping), so it never waits for a scan that is writing: under WAL a reader sees the history as
        it was before that write. Only the scans open it to write."""
        self._backfill = False
        self.enriched = 0  # stored rows replaced by a more complete copy (see add)
        self.rerated = 0   # stored rows Entra rated riskier since (see add)
        self.was_reset = False
        if read_only:
            self._conn = sqlite3.connect(f"{Path(path).resolve().as_uri()}?mode=ro", uri=True, timeout=30)
            return
        self._conn = sqlite3.connect(str(path), timeout=30)
        if str(path) != ":memory:":
            self._conn.execute("PRAGMA journal_mode=WAL")
        self.was_reset = self._migrate()
        self._conn.executescript(SCHEMA)
        if self._backfill:  # v2/v3 -> v4: (re)build the profile from the history we already have
            self._rebuild_profile()
        if not self._conn.execute("SELECT 1 FROM meta WHERE key='activity'").fetchone():
            self._rebuild_activity()  # once: from the sign-ins that are stored right now
            self._conn.execute("INSERT OR REPLACE INTO meta(key, value) VALUES('activity', '1')")
        self._conn.execute("INSERT OR REPLACE INTO meta(key, value) VALUES('schema', ?)", (str(SCHEMA_VERSION),))
        self._conn.commit()

    def _migrate(self) -> bool:
        """Drop history written by an older schema (it lacks fields the rules need). Returns True if reset."""
        tables = {r[0] for r in self._conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if "signins" not in tables:
            return False
        version = 1
        if "meta" in tables:
            row = self._conn.execute("SELECT value FROM meta WHERE key='schema'").fetchone()
            version = int(row[0]) if row else 1
        if version == SCHEMA_VERSION:
            return False
        if version in (2, 3, 4):
            self._backfill = True
            return False
        self._conn.executescript("DROP TABLE IF EXISTS signins; DROP TABLE IF EXISTS profile;")
        return True

    def _rebuild_profile(self) -> None:
        """Merge every stored successful sign-in into the profile (keeps entries of purged rows)."""
        agg: dict[tuple[str, str, str], list[float]] = {}
        for (data,) in self._conn.execute("SELECT data FROM signins WHERE error_code=0 AND user_id<>''"):
            s = SignIn.from_json(data)
            ts = s.created.timestamp()
            for kind, value in profile_values(s):
                if value:
                    entry = agg.setdefault((s.user_id, kind, value), [ts, ts, 0])
                    entry[0], entry[1], entry[2] = min(entry[0], ts), max(entry[1], ts), entry[2] + 1
        self._conn.executemany(
            "INSERT INTO profile(user_id, kind, value, first_ts, last_ts, n) VALUES(?,?,?,?,?,?) "
            "ON CONFLICT(user_id, kind, value) DO UPDATE SET first_ts=MIN(first_ts, excluded.first_ts), "
            "last_ts=MAX(last_ts, excluded.last_ts), n=MAX(n, excluded.n)",
            [(u, k, v, f, last, n) for (u, k, v), (f, last, n) in agg.items()])

    def _rebuild_activity(self) -> None:
        self._conn.execute("DELETE FROM activity")
        rows = [SignIn.from_json(data) for (data,) in
                self._conn.execute("SELECT data FROM signins WHERE error_code=0 AND user_id<>'' ORDER BY ts")]
        self._record_activity(rows)

    def _record_activity(self, signins: Sequence[SignIn]) -> None:
        """Extend the activity record with newly stored sign-ins (see the ``activity`` table). Sign-ins of services
        acting on a person's behalf are left out - they are not the person's device. Never fails the ingest."""
        try:
            from . import presence

            rows = sorted((s for s in signins if s.success and s.user_id and s.ip
                           and presence.device_class(s) != presence.SERVICE), key=lambda s: s.created)
            runs: dict[tuple[str, str, str], list] = {}  # key -> its current run [rowid, first, last, n]
            changed: dict[int, list] = {}                # rowid -> run that has to be written back
            for s in rows:
                key, ts = (s.user_id, presence.device_key(s), s.ip), s.created.timestamp()
                run = runs.get(key)
                if run is None:
                    row = self._conn.execute(
                        "SELECT rowid, first_ts, last_ts, n FROM activity WHERE user_id=? AND device=? AND ip=? "
                        "AND last_ts>=? AND first_ts<=? ORDER BY last_ts DESC LIMIT 1",
                        (*key, ts - ACTIVITY_GAP, ts + ACTIVITY_GAP)).fetchone()
                    run = list(row) if row else None
                if run is not None and run[1] - ACTIVITY_GAP <= ts <= run[2] + ACTIVITY_GAP:
                    run[1], run[2], run[3] = min(run[1], ts), max(run[2], ts), run[3] + 1
                    changed[run[0]] = run
                else:
                    cur = self._conn.execute(
                        "INSERT INTO activity(user_id, device, ip, first_ts, last_ts, n, data) VALUES(?,?,?,?,?,1,?)",
                        (*key, ts, ts, s.to_json()))
                    run = [cur.lastrowid, ts, ts, 1]
                runs[key] = run
            self._conn.executemany("UPDATE activity SET first_ts=?, last_ts=?, n=? WHERE rowid=?",
                                   [(run[1], run[2], run[3], rowid) for rowid, run in changed.items()])
        except Exception:  # the record is an extra: a problem with it must not stop the scan
            log.warning("Activity record not updated", exc_info=True)

    def activity(self, start: datetime, end: datetime, user_id: str | None = None) -> list[tuple[SignIn, datetime, datetime, int]]:
        """Runs of activity that overlap [start, end]: (first sign-in of the run, begin, end, number of sign-ins)."""
        sql = "SELECT data, first_ts, last_ts, n FROM activity WHERE last_ts>=? AND first_ts<=?" + (
            " AND user_id=?" if user_id else "") + " ORDER BY first_ts"
        params = (start.timestamp(), end.timestamp()) + ((user_id,) if user_id else ())
        return [(SignIn.from_json(data), datetime.fromtimestamp(first, timezone.utc), datetime.fromtimestamp(last, timezone.utc), n)
                for data, first, last, n in self._conn.execute(sql, params)]

    def close(self) -> None:
        self._conn.close()

    @property
    def conn(self) -> sqlite3.Connection:
        """The database connection, for companions that keep their own tables here (apps.AppStore)."""
        return self._conn

    # -------------------------------------------------------------- write
    def add(self, signins: Sequence[SignIn], unjudged: bool = False, since: datetime | None = None) -> list[SignIn]:
        """Insert unknown sign-ins. Returns only the ones that were not stored before.

        ``unjudged``: the new ones (from ``since`` on, when given) are marked as waiting to be judged, in the same
        step that stores them - see :meth:`pending` / :meth:`judged`.

        Entra first logs some events as a preliminary record and completes it seconds to minutes later: without
        UPN, network and location (seen with 50074), or with a preliminary result (50097 "device authentication"
        that becomes 50074 / 500121). A more complete copy, or one with a different result, replaces the stored
        row (counted in ``enriched``) but is not returned as new; a less complete copy never does.

        Entra ID Protection can also rate a sign-in after it was logged (a higher risk, another detection). A copy
        read again with such a rating puts it on the stored row (counted in ``rerated``) and - with ``unjudged`` - has
        the sign-in judged again: the rules saw it without that rating. It is not returned as new either.
        """
        if not signins:
            return []
        # Entra lists some sign-ins under ONE id in both feeds: the sign-in by hand, and a background record of the
        # same request (often a refused one). They are two events - the second gets a key of its own (id + TWIN), so
        # that neither replaces the other and the background copy can go after hours while the other stays.
        ids = sorted({s.id for s in signins})
        keys = ids + [i + t for i in ids for t in TWIN.values()]
        rows: dict[str, tuple[bool, int, bool, str | None]] = {}  # key -> (by hand, error code, partial, data if partial)
        for i in range(0, len(keys), 500):
            chunk = keys[i:i + 500]
            marks = ",".join("?" * len(chunk))
            for key, by_hand, code, partial, data in self._conn.execute(
                    f"SELECT id, interactive, error_code, (asn IS NULL OR country='' OR (user_id<>'' AND data NOT LIKE '%\"upn\":%')), "
                    f"CASE WHEN asn IS NULL OR country='' OR (user_id<>'' AND data NOT LIKE '%\"upn\":%') "
                    f"THEN data END FROM signins WHERE id IN ({marks})", chunk):
                rows[key] = (bool(by_hand), code, bool(partial), data)
        claimed: dict[str, bool] = {}  # keys taken by new sign-ins of this batch -> by hand

        def key_of(s: SignIn) -> str:
            twin = s.id + TWIN[bool(s.interactive)]
            if twin in rows or twin in claimed:
                return twin
            kind = rows[s.id][0] if s.id in rows else claimed.get(s.id)
            return s.id if kind is None or kind == bool(s.interactive) else twin

        keyed: list[tuple[str, SignIn]] = []
        for s in signins:
            key = key_of(s)
            if key not in rows:
                claimed.setdefault(key, bool(s.interactive))
            keyed.append((key, s))
        stored: dict[str, SignIn] = {k: SignIn.from_json(v[3]) for k, v in rows.items() if v[2] and v[3]}
        incoming = {key: s for key, s in keyed}
        risky = {key for key, s in keyed if _risk(s) or s.risk_events}
        changed = [k for k, v in rows.items() if k in incoming and k not in stored
                   and (incoming[k].error_code != v[1] or k in risky)]
        for i in range(0, len(changed), 500):  # result changed or a risk rating: load the stored copy to compare (rare)
            chunk = changed[i:i + 500]
            for key, data in self._conn.execute(
                    f"SELECT id, data FROM signins WHERE id IN ({','.join('?' * len(chunk))})", chunk):
                stored[key] = SignIn.from_json(data)
        fresh: dict[str, SignIn] = {}
        richer: dict[str, SignIn] = {}
        rated: dict[str, SignIn] = {}  # key -> the copy with a risk rating the stored row does not have yet
        for key, s in keyed:
            if key not in rows:
                fresh.setdefault(key, s)
                continue
            base = richer.get(key) or stored.get(key)
            # a changed result wins when the new copy is itself complete (the final record may list FEWER
            # passed steps than the preliminary one, e.g. 'Previously satisfied' disappears with 50097 -> 50074)
            if base is not None and (_detail(s) > _detail(base) or (s.error_code != base.error_code and _complete(s))):
                richer[key] = s
            if key in stored and _risk_rose(stored[key], s):
                rated[key] = s
        self.enriched += len(richer)
        for key, s in rated.items():  # (the rating goes onto the copy that is kept)
            richer[key] = replace(richer.get(key) or stored[key], risk_during=s.risk_during,
                                  risk_aggregated=s.risk_aggregated, risk_state=s.risk_state,
                                  risk_events=list(s.risk_events))
        self.rerated += len(rated)
        self._conn.executemany(
            "INSERT OR IGNORE INTO signins(id, ts, user_id, ip, country, error_code, interactive, has_geo,"
            " asn, device_id, session_id, app_id, data) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
            [(key, *_row(s)[1:]) for key, s in fresh.items()],
        )
        if unjudged:
            self._conn.executemany("INSERT OR IGNORE INTO unjudged(id, ts) VALUES(?,?)",
                                   [(key, s.created.timestamp()) for key, s in (*fresh.items(), *rated.items())
                                    if since is None or s.created >= since])
        self._conn.executemany(
            "UPDATE signins SET ts=?, user_id=?, ip=?, country=?, error_code=?, interactive=?, has_geo=?, asn=?,"
            " device_id=?, session_id=?, app_id=?, data=? WHERE id=?",
            [(*_row(s)[1:], key) for key, s in richer.items()],
        )
        profile = []
        for s in fresh.values():
            if s.success and s.user_id:
                ts = s.created.timestamp()
                profile.extend((s.user_id, kind, value, ts, ts) for kind, value in profile_values(s))
        self._conn.executemany(
            "INSERT INTO profile(user_id, kind, value, first_ts, last_ts, n) VALUES(?,?,?,?,?,1) "
            "ON CONFLICT(user_id, kind, value) DO UPDATE SET first_ts=MIN(first_ts, excluded.first_ts), "
            "last_ts=MAX(last_ts, excluded.last_ts), n=n+1", profile)
        # values a completed record adds (network, device ...) join the profile without counting the sign-in twice
        self._conn.executemany(
            "INSERT INTO profile(user_id, kind, value, first_ts, last_ts, n) VALUES(?,?,?,?,?,1) "
            "ON CONFLICT(user_id, kind, value) DO UPDATE SET first_ts=MIN(first_ts, excluded.first_ts), "
            "last_ts=MAX(last_ts, excluded.last_ts)",
            [(s.user_id, kind, value, s.created.timestamp(), s.created.timestamp())
             for s in richer.values() if s.success and s.user_id for kind, value in profile_values(s)])
        self._record_activity(list(fresh.values()))
        self._conn.commit()
        return list(fresh.values())

    def add_changes(self, changes: Sequence[AccountChange]) -> int:
        """Store account changes (MFA methods, password resets). Returns how many were new."""
        cur = self._conn.executemany(
            "INSERT OR IGNORE INTO changes(id, ts, user_id, data) VALUES(?,?,?,?)",
            [(c.id, c.created.timestamp(), c.user_id, c.to_json()) for c in changes])
        self._conn.commit()
        return max(0, cur.rowcount)

    def changes(self, start: datetime, end: datetime, user_id: str | None = None) -> list[AccountChange]:
        sql = "SELECT data FROM changes WHERE ts>=? AND ts<=?" + (" AND user_id=?" if user_id else "") + " ORDER BY ts"
        params = (start.timestamp(), end.timestamp()) + ((user_id,) if user_id else ())
        return [AccountChange.from_json(r[0]) for r in self._conn.execute(sql, params)]

    def add_indicators(self, indicators: Sequence[Any]) -> None:
        """Remember attacker addresses (the same address from the same finding again: the later time counts)."""
        self._conn.executemany(
            "INSERT INTO indicators(kind, value, source, user_id, ts, expires, data) VALUES(?,?,?,?,?,?,?) "
            "ON CONFLICT(kind, value, source, user_id) DO UPDATE SET ts=excluded.ts, expires=excluded.expires, "
            "data=excluded.data WHERE excluded.ts>=indicators.ts",
            [(i.kind, i.value, i.source, i.user_id, i.when.timestamp(), i.expires.timestamp(), i.to_json()) for i in indicators])
        self._conn.commit()

    def indicators(self, now: datetime) -> list[Any]:
        from .indicators import Indicator

        return [Indicator.from_json(r[0]) for r in self._conn.execute(
            "SELECT data FROM indicators WHERE expires>? AND ts<=? ORDER BY ts", (now.timestamp(), now.timestamp()))]

    def purge_indicators(self, now: datetime) -> None:
        self._conn.execute("DELETE FROM indicators WHERE expires<=?", (now.timestamp(),))
        self._conn.commit()

    def user_agent_seen(self, user_agent: str, before: datetime) -> bool:
        """Was this exact user agent used by anybody before ``before``? (Only asked for the few candidates of a wave.)"""
        needle = '"user_agent": ' + json.dumps(user_agent)
        return self._conn.execute("SELECT 1 FROM signins WHERE ts<? AND instr(data, ?)>0 LIMIT 1",
                                  (before.timestamp(), needle)).fetchone() is not None

    def ip_regular_users(self, ip: str, before: datetime) -> int:
        """How many accounts already signed in successfully from this address before ``before``."""
        return self._conn.execute("SELECT COUNT(DISTINCT user_id) FROM profile WHERE kind='ip' AND value=? AND first_ts<?",
                                  (ip, before.timestamp())).fetchone()[0]

    def incomplete(self, since: datetime, limit: int = 10) -> list[SignIn]:
        """Recent rows that look like Entra's preliminary record (user known, UPN not filled in yet)."""
        sql = ("SELECT data FROM signins WHERE ts>=? AND user_id<>'' AND data NOT LIKE '%\"upn\":%' "
               "ORDER BY ts DESC LIMIT ?")
        return [SignIn.from_json(r[0]) for r in self._conn.execute(sql, (since.timestamp(), int(limit)))]

    def pending(self) -> tuple[list[str], list[SignIn]]:
        """The sign-ins that are stored but not judged yet: (their keys for :meth:`judged`, the sign-ins)."""
        rows = self._conn.execute("SELECT u.id, s.data FROM unjudged u JOIN signins s ON s.id=u.id ORDER BY s.ts").fetchall()
        return [r[0] for r in rows], [SignIn.from_json(r[1]) for r in rows]

    def judged(self, keys: Sequence[str]) -> None:
        """These were judged and what was found is in the alert store: they wait no longer."""
        keys = list(keys)
        for i in range(0, len(keys), 500):
            chunk = keys[i:i + 500]
            self._conn.execute(f"DELETE FROM unjudged WHERE id IN ({','.join('?' * len(chunk))})", chunk)
        self._conn.commit()

    def purge(self, interactive_before: datetime, noninteractive_before: datetime) -> int:
        # what still waits to be judged is kept, however old a background record it is - until the history's own
        # limit: older than that, nothing is kept
        self._conn.execute("DELETE FROM unjudged WHERE ts<?", (interactive_before.timestamp(),))
        self._conn.execute("DELETE FROM forgotten WHERE ts<?", (interactive_before.timestamp(),))
        cur = self._conn.execute(
            "DELETE FROM signins WHERE ((interactive=1 AND ts<?) OR (interactive=0 AND ts<?)) "
            "AND id NOT IN (SELECT id FROM unjudged)",
            (interactive_before.timestamp(), noninteractive_before.timestamp()))
        self._conn.execute("DELETE FROM unjudged WHERE id NOT IN (SELECT id FROM signins)")
        self._conn.execute("DELETE FROM profile WHERE last_ts<?", (interactive_before.timestamp(),))
        self._conn.execute("DELETE FROM changes WHERE ts<?", (interactive_before.timestamp(),))
        self._conn.execute("DELETE FROM activity WHERE last_ts<?", (interactive_before.timestamp(),))
        self._conn.commit()
        return cur.rowcount

    def free_bytes(self) -> int:
        """Room in the file that holds nothing any more (pages of deleted rows)."""
        return (self._conn.execute("PRAGMA freelist_count").fetchone()[0]
                * self._conn.execute("PRAGMA page_size").fetchone()[0])

    def compact(self, min_free_bytes: int = 16_000_000, min_free_ratio: float = 0.25) -> int:
        """Give the room of deleted rows back to the disk when it is worth it: at least ``min_free_bytes`` and
        that share of the file. Returns the bytes given back (0: not worth it, or somebody else is reading)."""
        free = self.free_bytes()
        total = (self._conn.execute("PRAGMA page_count").fetchone()[0]
                 * self._conn.execute("PRAGMA page_size").fetchone()[0])
        if free <= 0 or free < min_free_bytes or free < total * min_free_ratio:
            return 0
        try:
            self._conn.commit()
            self._conn.execute("VACUUM")
            self._conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        except sqlite3.OperationalError:  # a window is reading the history right now: next week
            return 0
        return max(0, free - self.free_bytes())

    # --------------------------------------------------------------- read
    def count(self) -> int:
        return self._conn.execute("SELECT COUNT(*) FROM signins").fetchone()[0]

    def get(self, signin_id: str, interactive: bool | None = None) -> SignIn | None:
        """The sign-in with this id. One id can stand for two (see ``add``): ``interactive`` says which one is
        meant - the sign-in by hand or the background record; without it, the one first stored."""
        rows = self._conn.execute("SELECT id, interactive, data FROM signins WHERE id IN (?,?,?)",
                                  (signin_id, signin_id + TWIN[True], signin_id + TWIN[False])).fetchall()
        if interactive is not None:
            rows = [r for r in rows if bool(r[1]) == interactive]
        rows.sort(key=lambda r: r[0] != signin_id)
        return SignIn.from_json(rows[0][2]) if rows else None

    def query(self, start: datetime | None = None, end: datetime | None = None, *, user_id: str | None = None,
              ip: str | None = None, codes: Iterable[int] | None = None, success: bool | None = None,
              interactive_only: bool = False, session_id: str | None = None, device_id: str | None = None,
              limit: int | None = None) -> list[SignIn]:
        where, params = [], []
        for column, value in (("user_id", user_id), ("ip", ip), ("session_id", session_id), ("device_id", device_id)):
            if value is not None:
                where.append(f"{column}=?"); params.append(value)
        if start is not None:
            where.append("ts>=?"); params.append(start.timestamp())
        if end is not None:
            where.append("ts<=?"); params.append(end.timestamp())
        if codes is not None:
            codes = list(codes)
            where.append(f"error_code IN ({','.join('?' * len(codes))})"); params.extend(codes)
        if success is True:
            where.append("error_code=0")
        elif success is False:
            where.append("error_code<>0")
        if interactive_only:
            where.append("interactive=1")
        sql = "SELECT data FROM signins" + (" WHERE " + " AND ".join(where) if where else "") + " ORDER BY ts"
        if limit:
            sql += f" LIMIT {int(limit)}"
        return [SignIn.from_json(r[0]) for r in self._conn.execute(sql, params)]

    def candidates(self, start: datetime, end: datetime, codes: Iterable[int], group_by: str,
                   minimum: int, distinct_users: bool = False) -> list[str]:
        """Keys (user_id or ip) with at least ``minimum`` failures (or distinct users) in the range."""
        if group_by not in ("user_id", "ip"):
            raise ValueError(group_by)
        codes = list(codes)
        measure = "COUNT(DISTINCT user_id)" if distinct_users else "COUNT(*)"
        sql = (f"SELECT {group_by} FROM signins WHERE ts>=? AND ts<=? AND {group_by}<>'' "
               f"AND error_code IN ({','.join('?' * len(codes))}) GROUP BY {group_by} HAVING {measure}>=?")
        return [r[0] for r in self._conn.execute(sql, [start.timestamp(), end.timestamp(), *codes, minimum])]

    def user_countries(self, user_id: str, before: datetime, interactive_only: bool) -> Counter:
        sql = ("SELECT country, COUNT(*) FROM signins WHERE user_id=? AND ts<? AND error_code=0 AND country<>''"
               + (" AND interactive=1" if interactive_only else "") + " GROUP BY country")
        return Counter({c: n for c, n in self._conn.execute(sql, (user_id, before.timestamp()))})

    def previous_geo_success(self, user_id: str, before: datetime, after: datetime, exclude_id: str,
                             interactive_only: bool) -> SignIn | None:
        sql = ("SELECT data FROM signins WHERE user_id=? AND ts<=? AND ts>=? AND id<>? AND error_code=0 AND has_geo=1"
               + (" AND interactive=1" if interactive_only else "") + " ORDER BY ts DESC LIMIT 1")
        row = self._conn.execute(sql, (user_id, before.timestamp(), after.timestamp(), exclude_id)).fetchone()
        return SignIn.from_json(row[0]) if row else None

    # ------------------------------------------------- scoring baselines
    # These use the profile (all sign-in types, 30 days): phones and desktop apps mostly sign in
    # non-interactively, so the 3-hour non-interactive history alone would miss their devices/networks.
    def user_devices(self, user_id: str, before: datetime) -> set[str]:
        sql = "SELECT value FROM profile WHERE user_id=? AND kind='device' AND first_ts<?"
        return {r[0] for r in self._conn.execute(sql, (user_id, before.timestamp()))}

    def user_asns(self, user_id: str, before: datetime) -> set[int]:
        sql = "SELECT value FROM profile WHERE user_id=? AND kind='asn' AND first_ts<?"
        return {int(r[0]) for r in self._conn.execute(sql, (user_id, before.timestamp()))}

    def user_profile(self, user_id: str, kind: str, before: datetime) -> set[str]:
        """Values of one profile kind (ip, app, proto, country, asn, device, client) seen before ``before``."""
        sql = "SELECT value FROM profile WHERE user_id=? AND kind=? AND first_ts<?"
        return {r[0] for r in self._conn.execute(sql, (user_id, kind, before.timestamp()))}

    def user_clients(self, user_id: str, before: datetime) -> set[str]:
        sql = "SELECT value FROM profile WHERE user_id=? AND kind='client' AND first_ts<?"
        return {r[0] for r in self._conn.execute(sql, (user_id, before.timestamp()))}

    def app_network_users(self, app_id: str, asn: int, since: datetime) -> int:
        """For how many accounts an application signed in from one network since ``since`` (see app_network)."""
        return self._conn.execute(
            "SELECT COUNT(DISTINCT user_id) FROM profile WHERE kind='appnet' AND value=? AND last_ts>=?",
            (f"{app_id}|{asn}", since.timestamp())).fetchone()[0]

    def user_first_seen(self, user_id: str) -> datetime | None:
        """The earliest successful sign-in the profile knows of an account (None: none yet)."""
        row = self._conn.execute("SELECT MIN(first_ts) FROM profile WHERE user_id=?", (user_id,)).fetchone()
        return datetime.fromtimestamp(row[0]).astimezone() if row and row[0] is not None else None

    def user_anon_days(self, user_id: str, before: datetime) -> int:
        """Distinct earlier days on which the user signed in successfully through a VPN/anonymizer."""
        day = before.astimezone().strftime("%Y-%m-%d")
        sql = "SELECT COUNT(*) FROM profile WHERE user_id=? AND kind='anonday' AND value<?"
        return self._conn.execute(sql, (user_id, day)).fetchone()[0]

    def oldest(self, interactive_only: bool = True) -> datetime | None:
        row = self._conn.execute("SELECT MIN(ts) FROM signins" + (" WHERE interactive=1" if interactive_only else "")).fetchone()
        return datetime.fromtimestamp(row[0]).astimezone() if row and row[0] is not None else None

    def user_network_stats(self, user_id: str, asn: int) -> tuple[datetime, int] | None:
        """(first seen, successful sign-ins) of a network for the user, from the 30-day profile."""
        row = self._conn.execute("SELECT first_ts, n FROM profile WHERE user_id=? AND kind='asn' AND value=?",
                                 (user_id, str(asn))).fetchone()
        return (datetime.fromtimestamp(row[0]).astimezone(), int(row[1])) if row else None

    def forget(self, signins: Sequence[SignIn]) -> None:
        """Take sign-ins out of what was learned about their accounts (they stay in the history): the countries,
        networks, addresses ... that only they brought are no habit of the user. Used for sign-ins that were not the
        user's own doing - a device enrolment service acting for them (enrolment.py)."""
        from . import presence

        for s in signins:
            if not (s.success and s.user_id):
                continue
            key = f"{s.id}{TWIN[bool(s.interactive)]}"  # (the sign-in by hand and its background twin: each once)
            if self._conn.execute("SELECT 1 FROM forgotten WHERE id=?", (key,)).fetchone():
                continue  # a scan that ran again: its traces are out already
            self._conn.execute("INSERT INTO forgotten(id, ts) VALUES(?,?)", (key, s.created.timestamp()))
            self._conn.executemany("UPDATE profile SET n=n-1 WHERE user_id=? AND kind=? AND value=?",
                                   [(s.user_id, kind, value) for kind, value in profile_values(s)])
            ts = s.created.timestamp()
            self._conn.execute("DELETE FROM activity WHERE user_id=? AND device=? AND ip=? AND first_ts<=? AND last_ts>=?",
                               (s.user_id, presence.device_key(s), s.ip, ts, ts))
        self._conn.execute("DELETE FROM profile WHERE n<=0")
        self._conn.commit()

    def first_use(self, user_id: str, kind: str, value: str) -> datetime | None:
        """When the account first used a device, network ... (a profile kind and its value); None: never."""
        row = self._conn.execute("SELECT first_ts FROM profile WHERE user_id=? AND kind=? AND value=?",
                                 (user_id, kind, str(value))).fetchone()
        return datetime.fromtimestamp(row[0]).astimezone() if row else None

    def asn_user_count(self, asn: int, before: datetime, exclude_user: str = "") -> int:
        sql = "SELECT COUNT(DISTINCT user_id) FROM profile WHERE kind='asn' AND value=? AND first_ts<? AND user_id<>?"
        return self._conn.execute(sql, (str(asn), before.timestamp(), exclude_user)).fetchone()[0]

    def asn_users(self, asn: int, before: datetime) -> set[str]:
        """The accounts that used a network before ``before`` (what asn_user_count counts)."""
        sql = "SELECT DISTINCT user_id FROM profile WHERE kind='asn' AND value=? AND first_ts<?"
        return {r[0] for r in self._conn.execute(sql, (str(asn), before.timestamp()))}

    # ------------------------------------- machines whose place is not the person's (machines.py)
    # Each is asked once per run of the rules, never per sign-in.
    def device_users(self) -> list[tuple[str, str, int | None, str, int, datetime]]:
        """The activity record per device, account, network and device name: (device key - its id when it has one -,
        user id, AS number, device name, sign-ins, first seen)."""
        sql = ("SELECT device, user_id, json_extract(data, '$.asn'), json_extract(data, '$.device_name'), SUM(n), "
               "MIN(first_ts) FROM activity GROUP BY 1, 2, 3, 4")
        return [(device, user_id, int(asn) if asn else None, name or "", int(n), datetime.fromtimestamp(first, timezone.utc))
                for device, user_id, asn, name, n, first in self._conn.execute(sql)]

    def machine_marks(self, resource_ids: Iterable[str], start: datetime) -> list[SignIn]:
        """Stored successful sign-ins since ``start`` that tell of another machine (machines.py), in one pass: to one
        of these resources (a remote desktop client), with the device code flow, or with a remote desktop token."""
        ids = sorted(set(resource_ids)) or [""]
        sql = (f"SELECT data FROM signins WHERE ts>=? AND error_code=0 AND ("
               f"json_extract(data, '$.resource_id') IN ({','.join('?' * len(ids))}) "
               f"OR lower(json_extract(data, '$.auth_protocol'))='devicecode' "
               f"OR lower(json_extract(data, '$.incoming_token'))='remotedesktoptoken') ORDER BY ts")
        return [SignIn.from_json(r[0]) for r in self._conn.execute(sql, (start.timestamp(), *ids))]

    def activity_mentioning(self, text: str, start: datetime) -> list[tuple[SignIn, datetime, datetime, int]]:
        """Runs of activity since ``start`` whose first sign-in mentions ``text`` anywhere (as written): the same."""
        sql = "SELECT data, first_ts, last_ts, n FROM activity WHERE last_ts>=? AND instr(data, ?)>0 ORDER BY first_ts"
        return [(SignIn.from_json(data), datetime.fromtimestamp(first, timezone.utc), datetime.fromtimestamp(last, timezone.utc), n)
                for data, first, last, n in self._conn.execute(sql, (start.timestamp(), text))]

    def signins_at(self, user_id: str, ips: Iterable[str], start: datetime, end: datetime) -> list[SignIn]:
        """The account's stored successful sign-ins from these addresses between ``start`` and ``end``."""
        ips = sorted(set(ips))
        if not ips:
            return []
        rows: list[SignIn] = []
        for i in range(0, len(ips), 500):
            chunk = ips[i:i + 500]
            sql = (f"SELECT data FROM signins WHERE user_id=? AND ts>=? AND ts<=? AND error_code=0 "
                   f"AND ip IN ({','.join('?' * len(chunk))})")
            rows.extend(SignIn.from_json(r[0]) for r in self._conn.execute(sql, (user_id, start.timestamp(), end.timestamp(), *chunk)))
        return sorted(rows, key=lambda s: s.created)

    def signins_from(self, start: datetime, end: datetime, ips: Iterable[str] = (), asns: Iterable[int] = ()) -> list[SignIn]:
        """The stored sign-ins between ``start`` and ``end`` from any of these addresses or networks (any account,
        any result), oldest first."""
        found: dict[str, SignIn] = {}
        for column, values in (("ip", sorted({str(i) for i in ips if i})), ("asn", sorted({int(a) for a in asns if a}))):
            for i in range(0, len(values), 500):
                chunk = values[i:i + 500]
                sql = (f"SELECT id, data FROM signins WHERE ts>=? AND ts<=? "
                       f"AND {column} IN ({','.join('?' * len(chunk))})")
                for key, data in self._conn.execute(sql, (start.timestamp(), end.timestamp(), *chunk)):
                    found.setdefault(key, SignIn.from_json(data))
        return sorted(found.values(), key=lambda s: s.created)

    def network_runs(self, asn: int, user_ids: Iterable[str]) -> list[tuple[SignIn, datetime]]:
        """Runs of activity of these accounts on one network: (first sign-in of the run, its begin)."""
        users = sorted(set(user_ids))
        if not users:
            return []
        sql = (f"SELECT data, first_ts FROM activity WHERE user_id IN ({','.join('?' * len(users))}) "
               f"AND json_extract(data, '$.asn')=?")
        return [(SignIn.from_json(data), datetime.fromtimestamp(first, timezone.utc))
                for data, first in self._conn.execute(sql, (*users, int(asn)))]

    def ip_first_seen(self, ip: str) -> datetime | None:
        row = self._conn.execute("SELECT MIN(ts) FROM signins WHERE ip=?", (ip,)).fetchone()
        return datetime.fromtimestamp(row[0]).astimezone() if row and row[0] is not None else None

    def user_used_app(self, user_id: str, app_id: str, before: datetime) -> bool:
        sql = "SELECT 1 FROM signins WHERE user_id=? AND app_id=? AND ts<? AND error_code=0 LIMIT 1"
        return self._conn.execute(sql, (user_id, app_id, before.timestamp())).fetchone() is not None
