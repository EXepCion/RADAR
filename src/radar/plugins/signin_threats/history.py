"""Local sign-in history (SQLite) used for baselines, windowed detections and risk scoring."""
from __future__ import annotations

import bisect
import json
import logging
import sqlite3
import time
from collections import Counter
from contextlib import contextmanager
from dataclasses import replace
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable, Iterator, Sequence

from . import netintel
from .models import AccountChange, SignIn

log = logging.getLogger(__name__)
# how often SQLite looks at the clock while one statement runs (its virtual machine's steps: a few milliseconds' work)
PROGRESS_STEPS = 20_000


class TimeLimit(Exception):
    """A step ran out of the time it has (SignInHistory.time_limit): what it was doing is not complete."""

    def __init__(self, seconds: float):
        super().__init__(f"did not finish within {seconds:g} s")
        self.seconds = seconds


class _Connection(sqlite3.Connection):
    """The history's connection: while a time limit is on (SignInHistory.time_limit) it starts no statement once the
    time is up, and SQLite stops one that is running then - every way the history is used goes through here, the
    companions that keep their own tables in it (``conn``) included."""

    deadline: float | None = None  # time.monotonic() at which the time is up (None: no limit)
    limit = 0.0                    # the seconds the limit gave
    expired = False                # the limit stopped something - even if the code it stopped caught that

    def check(self) -> None:
        if self.deadline is not None and time.monotonic() >= self.deadline:
            self.expired = True
            raise TimeLimit(self.limit)

    def overdue(self) -> int:
        """SQLite's progress handler: non-zero stops the running statement (it then raises "interrupted")."""
        if self.deadline is not None and time.monotonic() >= self.deadline:
            self.expired = True
            return 1
        return 0

    def stopped(self, exc: sqlite3.OperationalError) -> None:
        """Raise TimeLimit for the error of a statement the progress handler stopped (else nothing)."""
        if self.expired and "interrupt" in str(exc).lower():
            raise TimeLimit(self.limit) from exc

    def execute(self, sql: str, parameters: Any = (), /) -> sqlite3.Cursor:  # type: ignore[override]
        self.check()
        try:
            return self.cursor(_Cursor).execute(sql, parameters)
        except sqlite3.OperationalError as exc:
            self.stopped(exc)
            raise

    def executemany(self, sql: str, parameters: Any, /) -> sqlite3.Cursor:  # type: ignore[override]
        self.check()
        try:
            return self.cursor(_Cursor).executemany(sql, parameters)
        except sqlite3.OperationalError as exc:
            self.stopped(exc)
            raise

    def executescript(self, script: str, /) -> sqlite3.Cursor:  # type: ignore[override]
        self.check()
        try:
            return self.cursor(_Cursor).executescript(script)
        except sqlite3.OperationalError as exc:
            self.stopped(exc)
            raise


class _Cursor(sqlite3.Cursor):
    """The rows of a statement are read step by step after it started: a stop for the time limit comes up here too."""

    def __next__(self) -> Any:
        try:
            return super().__next__()
        except sqlite3.OperationalError as exc:
            self.connection.stopped(exc)  # type: ignore[attr-defined]
            raise

    def fetchone(self) -> Any:
        try:
            return super().fetchone()
        except sqlite3.OperationalError as exc:
            self.connection.stopped(exc)  # type: ignore[attr-defined]
            raise

    def fetchmany(self, *args: Any, **kw: Any) -> list[Any]:
        try:
            return super().fetchmany(*args, **kw)
        except sqlite3.OperationalError as exc:
            self.connection.stopped(exc)  # type: ignore[attr-defined]
            raise

    def fetchall(self) -> list[Any]:
        try:
            return super().fetchall()
        except sqlite3.OperationalError as exc:
            self.connection.stopped(exc)  # type: ignore[attr-defined]
            raise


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


def _preliminary(s: SignIn) -> bool:
    """Entra's preliminary record of a sign-in: the account is known, its name not filled in yet (what ``incomplete``
    finds and the scans read again until it is completed). A network or place may be missing for good; a name not."""
    return bool(s.user_id) and not s.upn


def _fills(before: SignIn, after: SignIn) -> bool:
    """The completed copy fills in what the rules judged the sign-in without: the name, the network or the place."""
    return bool((after.upn and not before.upn) or (after.asn and not before.asn)
                or (after.country and not before.country))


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


class CountryTimes:
    """When an account signed in successfully from which country (SignInHistory.country_times): what
    :meth:`SignInHistory.user_countries` counts, for any time - read once, counted in memory. A run of the rules asks
    that for every sign-in it judges (new_country), and a backlog of days brings thousands of an account's sign-ins at
    once. ``hidden``: the account's sign-ins the rules must not see (rules._Without), taken off as it does."""

    def __init__(self, rows: Iterable[tuple[float, str, int]], hidden: Sequence[SignIn] = ()):
        every: dict[str, list[float]] = {}
        by_hand: dict[str, list[float]] = {}
        for ts, country, interactive in rows:
            every.setdefault(country, []).append(ts)
            if interactive:
                by_hand.setdefault(country, []).append(ts)
        # (the countries in the order SQLite's GROUP BY gives them: Counter.most_common keeps it among equal counts)
        self._every = {country: sorted(every[country]) for country in sorted(every)}
        self._by_hand = {country: sorted(by_hand[country]) for country in sorted(by_hand)}
        self._hidden = list(hidden)

    def before(self, before: datetime, interactive_only: bool) -> Counter:
        """The countries before ``before`` and how often: user_countries(user, before, interactive_only)."""
        moment, found = before.timestamp(), Counter()
        for country, times in (self._by_hand if interactive_only else self._every).items():
            n = bisect.bisect_left(times, moment)  # (how many lie before it)
            if n:
                found[country] = n
        if not self._hidden:
            return found
        for s in self._hidden:
            if s.success and s.country and s.created < before and (s.interactive or not interactive_only):
                found[s.country] -= 1
        return +found  # (what is left with a count)


class AccountProfile:
    """One account's 30-day profile (the ``profile`` table), read once (SignInHistory.account_profile): what
    user_profile, user_devices, user_asns, user_clients, first_use, user_first_seen, user_network_stats and
    user_anon_days answer, for any time - from memory. The rules ask these for every sign-in they judge (the assessor,
    signin_wave ...; RuleContext.profile); nothing writes the profile while they run."""

    def __init__(self, rows: Iterable[tuple[str, str, float, int]]):
        self._entries: dict[str, dict[str, tuple[float, int]]] = {}  # kind -> value -> (first seen, sign-ins)
        for kind, value, first, n in rows:
            self._entries.setdefault(kind, {})[value] = (first, n)
        self._times: dict[str, tuple[list[float], list[str]]] = {}  # kind -> its first-seen times in order, the values
        for kind, values in self._entries.items():
            ordered = sorted((first, value) for value, (first, _n) in values.items())
            self._times[kind] = ([first for first, _v in ordered], [value for _f, value in ordered])
        self._first = min((first for values in self._entries.values() for first, _n in values.values()), default=None)

    def values(self, kind: str, before: datetime) -> set[str]:
        """user_profile: the values of one kind first seen before ``before``."""
        times, values = self._times.get(kind, ([], []))
        return set(values[:bisect.bisect_left(times, before.timestamp())])

    def devices(self, before: datetime) -> set[str]:
        return self.values("device", before)

    def asns(self, before: datetime) -> set[int]:
        return {int(value) for value in self.values("asn", before)}

    def clients(self, before: datetime) -> set[str]:
        return self.values("client", before)

    def first_use(self, kind: str, value: Any) -> datetime | None:
        entry = self._entries.get(kind, {}).get(str(value))
        return datetime.fromtimestamp(entry[0]).astimezone() if entry else None

    def first_seen(self) -> datetime | None:
        return datetime.fromtimestamp(self._first).astimezone() if self._first is not None else None

    def network_stats(self, asn: Any) -> tuple[datetime, int] | None:
        entry = self._entries.get("asn", {}).get(str(asn))
        return (datetime.fromtimestamp(entry[0]).astimezone(), int(entry[1])) if entry else None

    def anon_days(self, before: datetime) -> int:
        day = before.astimezone().strftime("%Y-%m-%d")
        return sum(1 for value in self._entries.get("anonday", {}) if value < day)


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
-- compact 30-day profile of successful sign-ins of ALL types (successful non-interactive rows themselves are kept 3 h)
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
-- successful sign-ins while they are stored - the successful background sign-ins themselves go after a few hours.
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
-- Successful background sign-ins to the pages an account's MFA methods are changed on (SECURITY_INFO_APPS), kept for
-- the whole retention time (the sign-ins themselves go after a few hours). Additive, no schema bump needed.
CREATE TABLE IF NOT EXISTS page_signins (
    id       TEXT PRIMARY KEY,
    ts       REAL NOT NULL,
    user_id  TEXT NOT NULL,
    data     TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_page_signins_user ON page_signins(user_id, ts);
-- Sign-ins that are stored but not judged yet: marked when they are stored, cleared when the findings of the scan
-- that judged them are in the alert store. A scan that is stopped in between leaves them for the next one.
CREATE TABLE IF NOT EXISTS unjudged (id TEXT PRIMARY KEY, ts REAL NOT NULL);
-- Sign-ins whose traces were taken out of the profile (see forget): never twice.
CREATE TABLE IF NOT EXISTS forgotten (id TEXT PRIMARY KEY, ts REAL NOT NULL);
-- Sign-ins stored as Entra's preliminary record (the account known, its name not filled in yet) and not judged: they
-- wait for the completed record (then they wait in ``unjudged``: add) or until release_held judges them as they are.
-- Additive, no schema bump needed.
CREATE TABLE IF NOT EXISTS held (id TEXT PRIMARY KEY, ts REAL NOT NULL);
"""
ACTIVITY_GAP = 2 * 3600  # seconds without a sign-in that end a run of activity
BACKGROUND_FROM = "background_from"  # (meta) from when on the background sign-ins are all here: background_from
KEPT_FROM = "kept_from"  # (meta) the history's own limit, as the last purge applied it: kept_from
# (meta) per check that judges what it read only once it settled: up to where a delivered scan judged it (settled_line)
# - "settled:<rule id>"; the slow spray's under the key it was first kept by
SETTLED = "settled:"
SPRAY_SETTLED = "spray_settled"
# A wrong password (50126), the account locked by wrong ones (50053), one locked against a malicious address (50056):
# what the rules count as a guessed password (rules.FAILED_PASSWORD_CODES is this). Background sign-ins that failed
# with one are kept as long as the sign-ins by hand (purge) - a password spray shows in the background feed too, and a
# campaign counted in one scan is still there when a later one looks at it again. Not kept longer: an unknown account
# (50034) or a disabled one (50057) says nothing about a password, and a leaver's phone tries all day.
FAILED_PASSWORD_CODES = (50126, 50053, 50056)
# The pages an account's MFA methods and password are changed on. A successful background sign-in to one of them (the
# page opened in a session that was going on) is remembered as long as the sign-ins by hand - in a table of its own
# (page_signins), which only the check of account changes reads (rules.mfa_change): the sign-in itself goes after hours
# as any other, and nothing else that reads the history sees it for longer than those. They are few.
SECURITY_INFO_APPS = frozenset({
    "19db86c3-b2b9-44cc-b339-36da233a3be2",  # My Sign-ins (security info, password reset)
    "0000000c-0000-0000-c000-000000000000",  # Microsoft App Access Panel
    "8c59ead7-d703-4a27-9e55-c96a0054c8d2",  # My Profile
})
_KEPT_CODES = ",".join(str(int(c)) for c in FAILED_PASSWORD_CODES)
_KEPT_BACKGROUND = f"(interactive=0 AND error_code IN ({_KEPT_CODES}))"  # (rows in the history only for that)
# Each run's network and device name in columns of their own, and an index that holds all that Machines reads of the
# record (device_users: once per scan - from every run's JSON that took 11 to 16 s on 3,000 accounts, 0.2 s from the
# index). Not in SCHEMA: a history written before them gets them the way a new one does - once, in one step, at the
# first start that may write (_upgrade_activity). The columns have no type: they hold exactly what json_extract gives.
ACTIVITY_UPGRADE = (
    "ALTER TABLE activity ADD COLUMN asn",
    "ALTER TABLE activity ADD COLUMN device_name",
    "UPDATE activity SET asn=json_extract(data, '$.asn'), device_name=json_extract(data, '$.device_name')",
    "CREATE INDEX IF NOT EXISTS ix_activity_dev ON activity(device, user_id, asn, device_name, n, first_ts)",
)
ACTIVITY_COLUMNS = ("asn", "device_name")
DEVICE_USERS = "SELECT device, user_id, asn, device_name, SUM(n), MIN(first_ts) FROM activity GROUP BY 1, 2, 3, 4"
# (the same from the JSON: a history opened read-only before a scan upgraded it)
_DEVICE_USERS_JSON = ("SELECT device, user_id, json_extract(data, '$.asn'), json_extract(data, '$.device_name'), SUM(n), "
                      "MIN(first_ts) FROM activity GROUP BY 1, 2, 3, 4")


class SignInHistory:
    def __init__(self, path: Path | str, read_only: bool = False):
        """``read_only``: for whoever only reads - a window, the live map. Nothing is written when it opens (no
        upgrade, no bookkeeping), so it never waits for a scan that is writing: under WAL a reader sees the history as
        it was before that write. Only the scans open it to write."""
        self._backfill = False
        self.enriched = 0  # stored rows replaced by a more complete copy (see add)
        self.rerated = 0   # stored rows Entra rated riskier since (see add)
        self.was_reset = False
        self._conn: _Connection
        if read_only:
            self._conn = sqlite3.connect(f"{Path(path).resolve().as_uri()}?mode=ro", uri=True, timeout=30,
                                         factory=_Connection)
            self._activity_columns = self._has_activity_columns()  # (a scan has upgraded it - or not yet)
            return
        self._conn = sqlite3.connect(str(path), timeout=30, factory=_Connection)
        if str(path) != ":memory:":
            self._conn.execute("PRAGMA journal_mode=WAL")
        self.was_reset = self._migrate()
        self._conn.executescript(SCHEMA)
        self._activity_columns = self._upgrade_activity()
        if self._backfill:  # v2/v3 -> v4: (re)build the profile from the history we already have
            self._rebuild_profile()
        if not self._conn.execute("SELECT 1 FROM meta WHERE key='activity'").fetchone():
            self._rebuild_activity()  # once: from the sign-ins that are stored right now
            self._conn.execute("INSERT OR REPLACE INTO meta(key, value) VALUES('activity', '1')")
        if not self._conn.execute("SELECT 1 FROM meta WHERE key='page_signins'").fetchone():
            # once: those of the last day that are stored right now (as far back as an account change is judged)
            apps = ",".join("?" * len(SECURITY_INFO_APPS))
            self._conn.execute(
                "INSERT OR REPLACE INTO page_signins(id, ts, user_id, data) SELECT id, ts, user_id, data FROM signins "
                "WHERE ts>=(SELECT MAX(ts) FROM signins) - 86400 AND interactive=0 AND error_code=0 AND user_id<>'' "
                f"AND app_id IN ({apps})", sorted(SECURITY_INFO_APPS))
            self._conn.execute("INSERT OR REPLACE INTO meta(key, value) VALUES('page_signins', '1')")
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

    def _has_activity_columns(self) -> bool:
        """The activity record has its network and device name in columns (ACTIVITY_UPGRADE), filled."""
        try:
            have = {r[1] for r in self._conn.execute("PRAGMA table_info(activity)")}
            return set(ACTIVITY_COLUMNS) <= have and self._conn.execute(
                "SELECT 1 FROM meta WHERE key='activity_columns'").fetchone() is not None
        except sqlite3.Error:  # (a history without its tables yet)
            return False

    def _upgrade_activity(self) -> bool:
        """Give the activity record its columns (ACTIVITY_UPGRADE) - once, in one transaction with the mark that it is
        done: stopped half-way (the PC goes off, the process ends, a statement fails), nothing of it is there and the
        next start does it again. A history opened read-only is never upgraded: it reads the JSON until a scan has.
        Returns whether the record has its columns now; it is said in the log, with how long it took."""
        if self._has_activity_columns():
            self._fill_activity_columns()
            return True
        started = time.monotonic()
        try:
            self._conn.commit()
            self._conn.execute("BEGIN IMMEDIATE")
            have = {r[1] for r in self._conn.execute("PRAGMA table_info(activity)")}
            for step in ACTIVITY_UPGRADE:
                if not any(step.endswith(f"ADD COLUMN {column}") for column in have):
                    self._conn.execute(step)
            self._conn.execute("INSERT OR REPLACE INTO meta(key, value) VALUES('activity_columns', '1')")
            runs = self._conn.execute("SELECT COUNT(*) FROM activity").fetchone()[0]
            top = self._conn.execute("SELECT MAX(rowid) FROM activity").fetchone()[0] or 0
            self._conn.execute("INSERT OR REPLACE INTO meta(key, value) VALUES('activity_filled', ?)", (str(top),))
            self._conn.commit()
        except sqlite3.Error:
            self._conn.rollback()
            log.warning("Activity record not upgraded - it is read as before, and the next start tries again", exc_info=True)
            return False
        log.info("Activity record upgraded (once) in %.1f s for %d runs: their network and device name have columns of "
                 "their own", time.monotonic() - started, runs)
        return True

    def _fill_activity_columns(self) -> None:
        """Runs recorded since the last start without their columns get them: a version before this one, used for a
        while after the upgrade, records runs its own way. Only the runs added since are looked at (meta
        'activity_filled': the newest run seen so far)."""
        try:
            row = self._conn.execute("SELECT value FROM meta WHERE key='activity_filled'").fetchone()
            seen = int(row[0]) if row else 0
            top = self._conn.execute("SELECT MAX(rowid) FROM activity").fetchone()[0] or 0
            if top > seen:
                self._conn.execute(
                    "UPDATE activity SET asn=json_extract(data, '$.asn'), device_name=json_extract(data, '$.device_name') "
                    "WHERE rowid>? AND asn IS NULL AND device_name IS NULL", (seen,))
                self._conn.execute("INSERT OR REPLACE INTO meta(key, value) VALUES('activity_filled', ?)", (str(top),))
        except (sqlite3.Error, ValueError):
            log.warning("Runs of activity could not be checked for their columns", exc_info=True)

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
            firsts: dict[int, SignIn] = {}               # rowid -> its new first sign-in (one read late)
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
                    if ts < run[1]:  # (read late: it is the run's first sign-in now, as when read in time)
                        firsts[run[0]] = s
                    run[1], run[2], run[3] = min(run[1], ts), max(run[2], ts), run[3] + 1
                    changed[run[0]] = run
                else:
                    cur = self._conn.execute(
                        "INSERT INTO activity(user_id, device, ip, first_ts, last_ts, n, data, asn, device_name) VALUES("
                        "?1,?2,?3,?4,?5,1,?6,json_extract(?6, '$.asn'),json_extract(?6, '$.device_name'))"
                        if self._activity_columns else
                        "INSERT INTO activity(user_id, device, ip, first_ts, last_ts, n, data) VALUES(?,?,?,?,?,1,?)",
                        (*key, ts, ts, s.to_json()))
                    run = [cur.lastrowid, ts, ts, 1]
                runs[key] = run
            self._conn.executemany("UPDATE activity SET first_ts=?, last_ts=?, n=? WHERE rowid=?",
                                   [(run[1], run[2], run[3], rowid) for rowid, run in changed.items()])
            for rowid, s in firsts.items():
                self._set_run_data(rowid, s.to_json())
            for rowid in changed:
                self._join_runs(rowid)
        except Exception:  # the record is an extra: a problem with it must not stop the scan
            log.warning("Activity record not updated", exc_info=True)

    def _complete_activity(self, signins: Sequence[SignIn]) -> None:
        """A run whose first sign-in was stored as the preliminary record shows the completed one (its network, place)
        - as when the completed record is read first. Never fails the ingest."""
        try:
            for s in signins:
                for (rowid,) in self._conn.execute(
                        "SELECT rowid FROM activity WHERE user_id=? AND json_extract(data, '$.id')=?",
                        (s.user_id, s.id)).fetchall():
                    self._set_run_data(rowid, s.to_json())
        except Exception:  # the record is an extra
            log.warning("Activity record not completed", exc_info=True)

    def _set_run_data(self, rowid: int, data: str) -> None:
        self._conn.execute(
            "UPDATE activity SET data=?1, asn=json_extract(?1, '$.asn'), device_name=json_extract(?1, '$.device_name') "
            "WHERE rowid=?2" if self._activity_columns else "UPDATE activity SET data=?1 WHERE rowid=?2", (data, rowid))

    def _join_runs(self, rowid: int) -> None:
        """A sign-in read late can close the gap between two runs of the same device and address: one run then, as
        when the sign-ins are read in one go (the first sign-in of the earliest is its first)."""
        row = self._conn.execute("SELECT user_id, device, ip, first_ts, last_ts, n, data FROM activity WHERE rowid=?",
                                 (rowid,)).fetchone()
        if row is None:
            return
        user_id, device, ip, first, last, n, data = row
        others = self._conn.execute(
            "SELECT rowid, first_ts, last_ts, n, data FROM activity WHERE user_id=? AND device=? AND ip=? AND rowid<>? "
            "AND last_ts>=? AND first_ts<=?", (user_id, device, ip, rowid, first - ACTIVITY_GAP,
                                               last + ACTIVITY_GAP)).fetchall()
        if not others:
            return
        for _other, o_first, o_last, o_n, o_data in others:
            if o_first < first:
                data = o_data
            first, last, n = min(first, o_first), max(last, o_last), n + o_n
        self._conn.execute("UPDATE activity SET first_ts=?, last_ts=?, n=? WHERE rowid=?", (first, last, n, rowid))
        self._set_run_data(rowid, data)
        self._conn.executemany("DELETE FROM activity WHERE rowid=?", [(o[0],) for o in others])

    def activity(self, start: datetime, end: datetime, user_id: str | None = None,
                 device: str | None = None) -> list[tuple[SignIn, datetime, datetime, int]]:
        """Runs of activity that overlap [start, end]: (first sign-in of the run, begin, end, number of sign-ins).
        ``device``: only the runs of that device (its key: presence.device_key - its id, when it has one)."""
        sql = "SELECT data, first_ts, last_ts, n FROM activity WHERE last_ts>=? AND first_ts<=?" + (
            " AND user_id=?" if user_id else "") + (" AND device=?" if device else "") + " ORDER BY first_ts"
        params = (start.timestamp(), end.timestamp()) + ((user_id,) if user_id else ()) + ((device,) if device else ())
        return [(SignIn.from_json(data), datetime.fromtimestamp(first, timezone.utc), datetime.fromtimestamp(last, timezone.utc), n)
                for data, first, last, n in self._conn.execute(sql, params)]

    def close(self) -> None:
        self._conn.close()

    @property
    def conn(self) -> sqlite3.Connection:
        """The database connection, for companions that keep their own tables here (apps.AppStore)."""
        return self._conn

    # ---------------------------------------------------------- time limit
    @contextmanager
    def time_limit(self, seconds: float | None) -> Iterator[None]:
        """Inside the block the history has ``seconds`` (0 or None: no limit): once they are up, every statement is
        refused and one that is running is stopped - both with TimeLimit. A check of a scan that would otherwise run
        for hours (a backlog of days, a question that grew with the tenant) is stopped where it next asks the history;
        for a long loop in Python there is :meth:`check_time`. Whether the limit stopped something is
        :attr:`timed_out` - also when the code it stopped caught the TimeLimit and went on. Limits do not nest:
        leaving the block, however it is left, takes the limit away."""
        conn = self._conn
        conn.expired = False
        if not seconds or seconds <= 0:
            yield
            return
        conn.limit = float(seconds)
        conn.deadline = time.monotonic() + float(seconds)
        conn.set_progress_handler(conn.overdue, PROGRESS_STEPS)
        try:
            yield
        finally:
            conn.deadline = None
            conn.set_progress_handler(None, 0)

    @property
    def timed_out(self) -> bool:
        """The time limit of the current (or the last) :meth:`time_limit` block stopped something."""
        return bool(self._conn.expired)

    def check_time(self) -> None:
        """Raise TimeLimit when the time of the current :meth:`time_limit` block is up - for a loop in Python that asks
        the history nothing for a while."""
        self._conn.check()

    # -------------------------------------------------------------- write
    def add(self, signins: Sequence[SignIn], unjudged: bool = False, since: datetime | None = None) -> list[SignIn]:
        """Insert unknown sign-ins. Returns only the ones that were not stored before.

        ``unjudged``: the new ones (from ``since`` on, when given) are marked as waiting to be judged, in the same
        step that stores them - see :meth:`pending` / :meth:`judged`.

        Entra first logs some events as a preliminary record and completes it seconds to minutes later: without
        UPN, network and location (seen with 50074), or with a preliminary result (50097 "device authentication"
        that becomes 50074 / 500121). A more complete copy, or one with a different result, replaces the stored
        row (counted in ``enriched``) but is not returned as new; a less complete copy never does. With ``unjudged``,
        a preliminary record (no name yet: _preliminary) is not judged as it is - judged from it, the rules see a
        sign-in from nowhere: it waits (``held``) until the completed copy comes, which then waits to be judged, or
        until :meth:`release_held`. A sign-in judged before its completion is judged again when the completion fills
        in its name, network or place (_fills).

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
            def due(s: SignIn) -> bool:
                return since is None or s.created >= since

            # completed: what waited as a preliminary record waits to be judged now (held -> unjudged). One judged
            # before it was completed (held longer than release_held lets it wait, or stored by a release before
            # 1.0.16) is judged again when the completion fills in its name, network or place - once: a copy read
            # again later fills in nothing more. What still waits as a preliminary record is judged with its rating
            # once it is completed
            held = self._held_among(list(richer))
            moved = {key for key in held if not _preliminary(richer[key])}
            filled = [(key, s) for key, s in richer.items() if key not in held and key in stored
                      and _fills(stored[key], s)]
            waiting = [(key, s) for key, s in fresh.items() if not _preliminary(s)]
            waiting += [(key, richer[key]) for key in rated if key not in held] + filled
            self._conn.executemany("INSERT OR IGNORE INTO held(id, ts) VALUES(?,?)",
                                   [(key, s.created.timestamp()) for key, s in fresh.items()
                                    if _preliminary(s) and due(s)])
            self._conn.executemany("INSERT OR IGNORE INTO unjudged(id, ts) VALUES(?,?)",
                                   [(key, s.created.timestamp()) for key, s in waiting if due(s)]
                                   + [(key, richer[key].created.timestamp()) for key in moved])
            self._conn.executemany("DELETE FROM held WHERE id=?", [(key,) for key in moved])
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
        # values a completed record adds (network, device ...) join the profile, counted once for the sign-in - as when
        # the completed record is read first; what the stored copy brought is not counted twice
        added = []
        for key, s in richer.items():
            if not (s.success and s.user_id):
                continue
            before = stored.get(key)
            had = set(profile_values(before)) if before is not None and before.success and before.user_id else set()
            added.extend((s.user_id, kind, value, s.created.timestamp(), s.created.timestamp())
                         for kind, value in profile_values(s) if (kind, value) not in had)
        self._conn.executemany(
            "INSERT INTO profile(user_id, kind, value, first_ts, last_ts, n) VALUES(?,?,?,?,?,1) "
            "ON CONFLICT(user_id, kind, value) DO UPDATE SET first_ts=MIN(first_ts, excluded.first_ts), "
            "last_ts=MAX(last_ts, excluded.last_ts), n=n+1", added)
        self._remember_pages({**fresh, **richer}, set(richer))
        self._record_activity(list(fresh.values()))
        self._complete_activity([s for s in richer.values() if s.success and s.user_id])
        self._conn.commit()
        return list(fresh.values())

    def _remember_pages(self, stored: dict[str, SignIn], again: set[str]) -> None:
        """Remember the successful background sign-ins to a security-info page among what was just stored (key -> the
        sign-in as stored; ``again``: the keys of those a more complete copy replaced)."""
        pages = {key: s for key, s in stored.items()
                 if s.success and not s.interactive and s.user_id and s.app_id in SECURITY_INFO_APPS}
        self._conn.executemany("INSERT OR REPLACE INTO page_signins(id, ts, user_id, data) VALUES(?,?,?,?)",
                               [(key, s.created.timestamp(), s.user_id, s.to_json()) for key, s in pages.items()])
        self._conn.executemany("DELETE FROM page_signins WHERE id=?", [(key,) for key in again if key not in pages])

    def page_signins(self, user_id: str, start: datetime, end: datetime) -> list[SignIn]:
        """The account's successful background sign-ins to a security-info page (SECURITY_INFO_APPS) between ``start``
        and ``end``, oldest first - as long as the sign-ins by hand are kept."""
        return [SignIn.from_json(r[0]) for r in self._conn.execute(
            "SELECT data FROM page_signins WHERE user_id=? AND ts>=? AND ts<=? ORDER BY ts, id",
            (user_id, start.timestamp(), end.timestamp()))]

    def _held_among(self, keys: Sequence[str]) -> set[str]:
        """Which of these keys wait as a preliminary record (``held``)."""
        found: set[str] = set()
        for i in range(0, len(keys), 500):
            chunk = keys[i:i + 500]
            found.update(r[0] for r in self._conn.execute(
                f"SELECT id FROM held WHERE id IN ({','.join('?' * len(chunk))})", chunk))
        return found

    def release_held(self, before: datetime) -> int:
        """Preliminary records that happened before ``before`` and are not completed yet: they wait to be judged as
        they are (the completion, should it still come, is judged when it does: add). Returns how many."""
        cur = self._conn.execute("INSERT OR IGNORE INTO unjudged(id, ts) SELECT id, ts FROM held WHERE ts<?",
                                 (before.timestamp(),))
        self._conn.execute("DELETE FROM held WHERE ts<?", (before.timestamp(),))
        self._conn.commit()
        return max(0, cur.rowcount)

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

    def change(self, change_id: str) -> AccountChange | None:
        """The account change with this audit id (None: not stored, or no longer)."""
        row = self._conn.execute("SELECT data FROM changes WHERE id=?", (change_id,)).fetchone()
        return AccountChange.from_json(row[0]) if row else None

    def trusted_at(self, ip: str, before: datetime) -> bool:
        """Did Entra take this address for a trusted named location in a sign-in at or before ``before``? (Of the
        sign-ins still stored.)"""
        return self._conn.execute("SELECT 1 FROM signins WHERE ip=? AND ts<=? AND instr(data, ?)>0 LIMIT 1",
                                  (ip, before.timestamp(), '"trusted_network": true')).fetchone() is not None

    def add_indicators(self, indicators: Sequence[Any]) -> None:
        """Remember attacker addresses: one proved again is merged with what is kept (indicators._merge - the same
        alert read further: its latest sign-in; another alert: the first proof stays, also when it is read later). What
        proves an address that is known already belongs to the same alert about it (indicators.one_alert)."""
        from .indicators import Indicator, _merge, one_alert

        for i in sorted(indicators, key=lambda i: i.begun or i.when):
            row = self._conn.execute("SELECT data FROM indicators WHERE kind=? AND value=? AND source=? AND user_id=?",
                                     (i.kind, i.value, i.source, i.user_id)).fetchone()
            old = Indicator.read(row[0]) if row else None  # (a row that cannot be read: the new proof replaces it)
            merged = _merge(old, i)
            self._store_indicators(one_alert(self.address_marks(i.value), merged) if i.kind == "ip" else [merged])
        self._conn.commit()

    def _store_indicators(self, marks: Sequence[Any]) -> None:
        self._conn.executemany(
            "INSERT INTO indicators(kind, value, source, user_id, ts, expires, data) VALUES(?,?,?,?,?,?,?) "
            "ON CONFLICT(kind, value, source, user_id) DO UPDATE SET ts=excluded.ts, expires=excluded.expires, "
            "data=excluded.data",
            [(i.kind, i.value, i.source, i.user_id, i.when.timestamp(), i.expires.timestamp(), i.to_json()) for i in marks])

    def address_marks(self, ip: str) -> list[Any]:
        """Every mark stored for an address - also the expired ones purge_indicators keeps."""
        from .indicators import Indicator

        rows = self._conn.execute("SELECT data FROM indicators WHERE kind='ip' AND value=? ORDER BY ts, source, user_id",
                                  (ip,)).fetchall()
        return [mark for (data,) in rows if (mark := Indicator.read(data)) is not None]

    def drop_indicators(self, kind: str, values: Sequence[str]) -> int:
        """Forget marks the events say no longer hold (a network somebody signs in from). Returns how many."""
        cur = self._conn.executemany("DELETE FROM indicators WHERE kind=? AND value=?", [(kind, v) for v in values])
        self._conn.commit()
        return max(0, cur.rowcount)

    def indicators(self, now: datetime) -> list[Any]:
        from .indicators import Indicator

        # (in a fixed order - by time, then rule, account, value: of marks equal in weight, which one an alert names
        # does not depend on which scan stored which first)
        rows = self._conn.execute(
            "SELECT data FROM indicators WHERE expires>? AND ts<=? ORDER BY ts, source, user_id, kind, value",
            (now.timestamp(), now.timestamp())).fetchall()
        return [mark for (data,) in rows if (mark := Indicator.read(data)) is not None]

    def purge_indicators(self, now: datetime) -> None:
        """Forget the marks that expired. Of an address that is still marked, those its alert began with stay
        (indicators.standing): they count against nothing any more (``indicators`` leaves them out), but the alert about
        the address goes on under its key and does not take their accounts for new ones (rules.hostile_reuse)."""
        from .indicators import standing

        kept = set()
        for (ip,) in self._conn.execute("SELECT DISTINCT value FROM indicators WHERE kind='ip' AND expires<=?",
                                        (now.timestamp(),)).fetchall():
            kept.update((m.value, m.source, m.user_id) for m in standing(self.address_marks(ip), now))
        gone = [r for r in self._conn.execute("SELECT kind, value, source, user_id FROM indicators WHERE expires<=?",
                                              (now.timestamp(),)).fetchall() if r[0] != "ip" or tuple(r[1:]) not in kept]
        self._conn.executemany("DELETE FROM indicators WHERE kind=? AND value=? AND source=? AND user_id=?", gone)
        self._conn.commit()

    def user_agent_seen(self, user_agent: str, before: datetime) -> bool:
        """Was this exact user agent used by anybody before ``before``? (Only asked for the few candidates of a wave.)
        A background wrong password does not count: it is kept for the password spray only (purge) - a tool that
        guessed in the background last week is not known for that."""
        needle = '"user_agent": ' + json.dumps(user_agent)
        return self._conn.execute(f"SELECT 1 FROM signins WHERE ts<? AND instr(data, ?)>0 AND NOT {_KEPT_BACKGROUND} "
                                  "LIMIT 1", (before.timestamp(), needle)).fetchone() is not None

    def ip_regular_users(self, ip: str, before: datetime) -> int:
        """How many accounts already signed in successfully from this address before ``before``."""
        return self._conn.execute("SELECT COUNT(DISTINCT user_id) FROM profile WHERE kind='ip' AND value=? AND first_ts<?",
                                  (ip, before.timestamp())).fetchone()[0]

    def incomplete(self, since: datetime, limit: int = 10) -> list[SignIn]:
        """Recent rows that look like Entra's preliminary record (user known, UPN not filled in yet)."""
        sql = ("SELECT data FROM signins WHERE ts>=? AND user_id<>'' AND data NOT LIKE '%\"upn\":%' "
               "ORDER BY ts DESC LIMIT ?")
        return [SignIn.from_json(r[0]) for r in self._conn.execute(sql, (since.timestamp(), int(limit)))]

    def pending(self, limit: int | None = None) -> tuple[list[str], list[SignIn]]:
        """The sign-ins that are stored but not judged yet: (their keys for :meth:`judged`, the sign-ins), the oldest
        first. ``limit``: only the oldest so many - a backlog of days is judged in portions, and what is not in this one
        is not even read (hundreds of thousands take gigabytes of memory)."""
        # The waiting list picks the sign-ins first, and only those are read. Joined the plain way, SQLite walked ALL
        # stored sign-ins by their time to find the few that wait: 19 s for 500 new ones in a history of a million.
        # (LIMIT -1 is no limit; any LIMIT keeps SQLite from folding the inner query back into that plain join.
        # A waiting entry whose sign-in is gone takes no place in the portion.)
        sql = ("SELECT p.id, s.data FROM (SELECT u.id, u.ts FROM unjudged u"
               " WHERE EXISTS (SELECT 1 FROM signins WHERE id=u.id) ORDER BY u.ts LIMIT ?) p"
               " JOIN signins s ON s.id=p.id ORDER BY p.ts")
        rows = self._conn.execute(sql, (int(limit) if limit else -1,)).fetchall()
        return [r[0] for r in rows], [SignIn.from_json(r[1]) for r in rows]

    def waiting(self) -> int:
        """How many sign-ins wait to be judged (see :meth:`pending`)."""
        return self._conn.execute("SELECT COUNT(*) FROM unjudged u JOIN signins s ON s.id=u.id").fetchone()[0]

    def oldest_waiting(self) -> datetime | None:
        """When the oldest sign-in that waits to be judged happened (None: nothing waits)."""
        # (from the waiting list, as in pending: joined the plain way, SQLite walked the stored sign-ins by their time)
        row = self._conn.execute(
            "SELECT MIN(u.ts) FROM unjudged u WHERE EXISTS (SELECT 1 FROM signins WHERE id=u.id)").fetchone()
        return datetime.fromtimestamp(row[0], timezone.utc) if row and row[0] is not None else None

    def judged(self, keys: Sequence[str]) -> None:
        """These were judged and what was found is in the alert store: they wait no longer."""
        keys = list(keys)
        for i in range(0, len(keys), 500):
            chunk = keys[i:i + 500]
            self._conn.execute(f"DELETE FROM unjudged WHERE id IN ({','.join('?' * len(chunk))})", chunk)
        self._conn.commit()

    def purge(self, interactive_before: datetime, noninteractive_before: datetime,
              unknown_from: datetime | None = None) -> int:
        """Take what is older than the history keeps: everything before ``interactive_before`` (its own limit,
        retention_days), the background sign-ins before ``noninteractive_before`` - but those that failed at the
        password (FAILED_PASSWORD_CODES: kept as long as the sign-ins by hand), and what still waits to be judged.
        Both lines are kept with it, in the same commit: background_from and kept_from.

        ``unknown_from``: the moment of this purge. Where no line of a purge before can be read - a history kept by a
        version before this one, which kept none; one whose line is damaged, or was kept without its limit by a build
        before this one, which guessed it - what was taken before is not known, only that it was taken before now
        (a sign-in is read after it happened, and taken after it was read): nothing before this moment counts as
        complete. That never moves the line back - whatever a purge kept lies before the moment it purged. None: nothing
        was taken before (a history made just now)."""
        # what still waits to be judged is kept, however old a background record it is - until the history's own
        # limit: older than that, nothing is kept
        self._conn.execute("DELETE FROM unjudged WHERE ts<?", (interactive_before.timestamp(),))
        self._conn.execute("DELETE FROM held WHERE ts<?", (interactive_before.timestamp(),))
        self._conn.execute("DELETE FROM forgotten WHERE ts<?", (interactive_before.timestamp(),))
        # (a preliminary record waiting for its completion is kept as what waits to be judged is)
        # A background wrong password goes with the later of the two lines - with the sign-ins by hand, or with the
        # background ones where those are kept longer (then the plain form says it). Two branches, each on the time
        # index: with a third SQLite walks the whole table.
        if interactive_before <= noninteractive_before:
            which = f"(ts<? OR (interactive=0 AND ts<? AND error_code NOT IN ({_KEPT_CODES})))"
        else:
            which = "((interactive=1 AND ts<?) OR (interactive=0 AND ts<?))"
        cur = self._conn.execute(
            f"DELETE FROM signins WHERE {which} "
            "AND id NOT IN (SELECT id FROM unjudged) AND id NOT IN (SELECT id FROM held)",
            (interactive_before.timestamp(), noninteractive_before.timestamp()))
        self._conn.execute("DELETE FROM unjudged WHERE id NOT IN (SELECT id FROM signins)")
        self._conn.execute("DELETE FROM held WHERE id NOT IN (SELECT id FROM signins)")
        self._conn.execute("DELETE FROM profile WHERE last_ts<?", (interactive_before.timestamp(),))
        self._conn.execute("DELETE FROM changes WHERE ts<?", (interactive_before.timestamp(),))
        self._conn.execute("DELETE FROM page_signins WHERE ts<?", (interactive_before.timestamp(),))
        self._conn.execute("DELETE FROM activity WHERE last_ts<?", (interactive_before.timestamp(),))
        # from when on every background sign-in read is still here: never earlier than a purge before took them
        known = self.background_from() if self.kept_from() is not None else None
        held = known or unknown_from
        line = max(noninteractive_before, held) if held else noninteractive_before
        self._conn.executemany("INSERT OR REPLACE INTO meta(key, value) VALUES(?, ?)",
                               [(BACKGROUND_FROM, repr(line.timestamp())),
                                (KEPT_FROM, repr(interactive_before.timestamp()))])
        self._conn.commit()
        return cur.rowcount

    def _meta_time(self, key: str) -> datetime | None:
        row = self._conn.execute("SELECT value FROM meta WHERE key=?", (key,)).fetchone()
        try:
            return datetime.fromtimestamp(float(row[0]), timezone.utc) if row else None
        except (TypeError, ValueError, OverflowError, OSError):
            return None

    def background_from(self) -> datetime | None:
        """From when on the history holds every background sign-in it read: before that a purge took them
        (non_interactive_retention_hours), except those still waiting to be judged and those that failed at the
        password (kept as long as the sign-ins by hand: they do not move this line). None: not known - nothing purged
        yet, or only by a version before this one, which kept no such line; or what is kept cannot be read. A re-run
        of the rules (plugin.reevaluate) judges again only where this lies at or before kept_from."""
        return self._meta_time(BACKGROUND_FROM)

    def kept_from(self) -> datetime | None:
        """The history's own limit as the last purge applied it (retention_days): it holds nothing older, of either
        kind (but background sign-ins kept longer than that). None: not known - nothing purged by this version yet, or
        what is kept cannot be read."""
        return self._meta_time(KEPT_FROM)

    @staticmethod
    def _settled_key(rule_id: str) -> str:
        return SPRAY_SETTLED if rule_id == "slow_spray" else SETTLED + rule_id

    def settled_line(self, rule_id: str) -> datetime | None:
        """Up to where the check ``rule_id`` judged what it waits to settle before it judges it (rules.SETTLING: a wrong
        password that can no longer be put right, an attempt the person did not complete ...), in a scan whose findings
        are in the alert store (set_settled_lines): what settled after it is owed a judgement, however long the next
        scan is in coming. None: never - or what is kept cannot be read."""
        return self._meta_time(self._settled_key(rule_id))

    def set_settled_lines(self, lines: dict[str, datetime]) -> None:
        """A scan whose findings are in the alert store had each check judge what settled up to its line (rule id ->
        line). A line is never moved back."""
        rows = []
        for rule_id, line in lines.items():
            known = self.settled_line(rule_id)
            if known is None or line > known:
                rows.append((self._settled_key(rule_id), repr(line.timestamp())))
        if rows:
            self._conn.executemany("INSERT OR REPLACE INTO meta(key, value) VALUES(?, ?)", rows)
            self._conn.commit()

    def spray_settled(self) -> datetime | None:
        """The slow spray's line (settled_line): up to where it judged the wrong passwords once they could no longer be
        put right."""
        return self.settled_line("slow_spray")

    def set_spray_settled(self, line: datetime) -> None:
        """The slow spray judged the wrong passwords settled up to ``line`` (set_settled_lines). Never moved back."""
        self.set_settled_lines({"slow_spray": line})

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
                   minimum: int, distinct_users: bool = False, min_ips: int = 0) -> list[str]:
        """Keys (user_id or ip) with at least ``minimum`` failures (or distinct users) in the range - and with
        ``min_ips``, from at least that many addresses (no address counts as one, as it does in a set of them)."""
        if group_by not in ("user_id", "ip"):
            raise ValueError(group_by)
        codes = list(codes)
        measure = "COUNT(DISTINCT user_id)" if distinct_users else "COUNT(*)"
        sql = (f"SELECT {group_by} FROM signins WHERE ts>=? AND ts<=? AND {group_by}<>'' "
               f"AND error_code IN ({','.join('?' * len(codes))}) GROUP BY {group_by} HAVING {measure}>=?"
               + (" AND COUNT(DISTINCT ip) + MAX(ip IS NULL)>=?" if min_ips else ""))
        return [r[0] for r in self._conn.execute(sql, [start.timestamp(), end.timestamp(), *codes, minimum]
                                                 + ([min_ips] if min_ips else []))]

    def user_countries(self, user_id: str, before: datetime, interactive_only: bool) -> Counter:
        sql = ("SELECT country, COUNT(*) FROM signins WHERE user_id=? AND ts<? AND error_code=0 AND country<>''"
               + (" AND interactive=1" if interactive_only else "") + " GROUP BY country")
        return Counter({c: n for c, n in self._conn.execute(sql, (user_id, before.timestamp()))})

    def country_times(self, user_id: str, hidden: Sequence[SignIn] = ()) -> CountryTimes:
        """The account's successful sign-ins with a country, read once: :meth:`user_countries` for any time."""
        return CountryTimes(self._conn.execute(
            "SELECT ts, country, interactive FROM signins WHERE user_id=? AND error_code=0 AND country<>''", (user_id,)),
            hidden)

    def account_profile(self, user_id: str) -> AccountProfile:
        """The account's 30-day profile, read once: the questions below for any time."""
        return AccountProfile(self._conn.execute("SELECT kind, value, first_ts, n FROM profile WHERE user_id=?", (user_id,)))

    def previous_geo_success(self, user_id: str, before: datetime, after: datetime, exclude_id: str,
                             interactive_only: bool) -> SignIn | None:
        sql = ("SELECT data FROM signins WHERE user_id=? AND ts<=? AND ts>=? AND id<>? AND error_code=0 AND has_geo=1"
               + (" AND interactive=1" if interactive_only else "") + " ORDER BY ts DESC LIMIT 1")
        row = self._conn.execute(sql, (user_id, before.timestamp(), after.timestamp(), exclude_id)).fetchone()
        return SignIn.from_json(row[0]) if row else None

    # ------------------------------------------------- scoring baselines
    # These use the profile (all sign-in types, 30 days): phones and desktop apps mostly sign in
    # non-interactively, so the successful background sign-ins, kept 3 hours, alone would miss their devices/networks.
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

    def asn_first_uses(self, asn: int) -> dict[str, float]:
        """When each account first used a network (what asn_user_count and asn_users count, for any moment: read once
        per network, not once per sign-in)."""
        sql = "SELECT user_id, MIN(first_ts) FROM profile WHERE kind='asn' AND value=? GROUP BY user_id"
        return {r[0]: r[1] for r in self._conn.execute(sql, (str(asn),)) if r[1] is not None}

    def asn_users(self, asn: int, before: datetime) -> set[str]:
        """The accounts that used a network before ``before`` (what asn_user_count counts)."""
        sql = "SELECT DISTINCT user_id FROM profile WHERE kind='asn' AND value=? AND first_ts<?"
        return {r[0] for r in self._conn.execute(sql, (str(asn), before.timestamp()))}

    # ------------------------------------- machines whose place is not the person's (machines.py)
    # Each is asked once per run of the rules, never per sign-in.
    def device_users(self) -> list[tuple[str, str, int | None, str, int, datetime]]:
        """The activity record per device, account, network and device name: (device key - its id when it has one -,
        user id, AS number, device name, sign-ins, first seen) - from the columns and their index, once a scan has
        given the record them (ACTIVITY_UPGRADE), else from each run's JSON."""
        sql = DEVICE_USERS if self._activity_columns else _DEVICE_USERS_JSON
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

    def activity_from(self, start: datetime, end: datetime, ips: Iterable[str] = (),
                      asns: Iterable[int] = ()) -> list[tuple[SignIn, datetime, datetime, int]]:
        """Runs of activity that overlap [start, end] from any of these addresses or networks (any account), oldest
        first: (first sign-in of the run, begin, end, number of sign-ins) - the successful sign-ins signins_from gives,
        as long as the sign-ins by hand are kept (the background ones themselves go after hours: their runs stay)."""
        found: dict[int, tuple[SignIn, datetime, datetime, int]] = {}
        asn = "asn" if self._activity_columns else "json_extract(data, '$.asn')"
        for column, values in (("ip", sorted({str(i) for i in ips if i})), (asn, sorted({int(a) for a in asns if a}))):
            for i in range(0, len(values), 500):
                chunk = values[i:i + 500]
                sql = (f"SELECT rowid, data, first_ts, last_ts, n FROM activity WHERE last_ts>=? AND first_ts<=? "
                       f"AND {column} IN ({','.join('?' * len(chunk))})")
                for rowid, data, first, last, n in self._conn.execute(sql, (start.timestamp(), end.timestamp(), *chunk)):
                    if rowid not in found:
                        found[rowid] = (SignIn.from_json(data), datetime.fromtimestamp(first, timezone.utc),
                                        datetime.fromtimestamp(last, timezone.utc), n)
        return sorted(found.values(), key=lambda run: (run[1], run[0].id))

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
        """The first stored sign-in from this address. A background wrong password does not count: it is kept for the
        password spray only (purge) - an address that guessed in the background last week is not established by that."""
        row = self._conn.execute(f"SELECT ts FROM signins WHERE ip=? AND NOT {_KEPT_BACKGROUND} ORDER BY ts LIMIT 1",
                                 (ip,)).fetchone()
        return datetime.fromtimestamp(row[0]).astimezone() if row and row[0] is not None else None

    def user_used_app(self, user_id: str, app_id: str, before: datetime) -> bool:
        sql = "SELECT 1 FROM signins WHERE user_id=? AND app_id=? AND ts<? AND error_code=0 LIMIT 1"
        return self._conn.execute(sql, (user_id, app_id, before.timestamp())).fetchone() is not None
