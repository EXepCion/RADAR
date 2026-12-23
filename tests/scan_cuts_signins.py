"""Scan cuts for the sign-in plug-in (test tooling): the same sign-ins and audit entries, read by scans cut
in different ways, must end in the same alerts.

A World is one fixed set of events - sign-ins (each with when it happened and when Microsoft LISTS it, possibly in
versions: a preliminary record completed later, a risk rating added later), audit entries (the same), the copy of the
accounts and the audit watch's account events. ``Radar`` runs the real SignInThreatsPlugin against a fake Graph that
answers only what is listed by the scan's time, and delivers each scan's findings to a real AlertCenter on a real
Store (a file in the run's folder) as App.deliver does - then the plug-in's bookmarks move (ctx.delivered). The clock
the scan sees (PluginContext.now) is the scan's time.

The invariants this is built to check:
1. END STATE: after the last scan the alerts equal those of ONE scan that reads all events at the end (after a
   warm-up scan before them): keys, level, score, reasons, title, summary, fields, evidence (as a set), status,
   signal, ties, proof keys.
2. RE-READ: a scan handed only what earlier scans had changes nothing and announces nothing.
3. ANNOUNCEMENTS: never more often than first + each time really worse (alerts._worse); everything the one-scan run
   announces is announced in every cut.
4. LATE WITHIN THE WINDOW: an entry listed late within what the docs promise ends the same as listed on time.
5. RESTART: a new plug-in object and AlertCenter on the same store between two scans changes nothing.
6. ORDER: the audit watch's account events written before or after the sign-in scan of the same minute.

``end_state`` gives a comparable form; ``differences`` names what differs, key by key (``merged_ok``: what the user
sees - an alert only one way told and then merged into an alert both hold is no difference). Example data only:
contoso.com, example GUIDs, documentation addresses and AS numbers."""
from __future__ import annotations

import copy
import json
import logging
import os
import random
import re
import threading
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Iterable
from unittest import mock

from radar.alerts import MERGED_KEY_FIELD, MUTED, AlertCenter
from radar.graph import GraphError, Page
from radar.plugin_api import PluginContext, PluginState, Severity
from radar.plugins.signin_threats import SignInThreatsPlugin
from radar.plugins.signin_threats.accounts import DISABLED, ENABLED, AccountDirectory, AccountInfo
from radar.plugins.signin_threats.history import SignInHistory
from radar.plugins.signin_threats.models import graph_time, parse_time
from radar.store import Store

PLUGIN = "signin_threats"
HAND, BG, APP = "interactiveUser", "nonInteractiveUser", "servicePrincipal"
LOG = logging.getLogger("radar.plugin.signin_threats")

#: how many seeded cuts the sweeps try (the tests read it; a hunting run sets it high)
SWEEP = int(os.environ.get("RADAR_CUT_SWEEP", "6") or 6)


# ================================================================================================ time and places
def local(y: int, mo: int, d: int, h: int = 0, mi: int = 0, s: int = 0) -> datetime:
    """A moment of this PC's local time, in UTC (day and week keys are local days and weeks)."""
    return datetime(y, mo, d, h, mi, s).astimezone().astimezone(timezone.utc)


BASE = local(2026, 11, 10, 9, 0)      # a Tuesday, 09:00 local: the warm-up scan


def iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


# where people and attackers are (documentation AS numbers; 64511/64512 are declared hosting networks in SETTINGS)
TORONTO = dict(country="CA", city="Toronto", lat=43.65, lon=-79.38, asn=64500)
MONTREAL = dict(country="CA", city="Montreal", lat=45.50, lon=-73.57, asn=64501)
VPS_CA = dict(country="CA", city="Montreal", lat=45.50, lon=-73.57, asn=64512)      # a hosting network in Canada
AMSTERDAM = dict(country="NL", city="Amsterdam", lat=52.37, lon=4.90, asn=64511)    # a hosting network abroad
SAO_PAULO = dict(country="BR", city="Sao Paulo", lat=-23.55, lon=-46.63, asn=64510)
LAGOS = dict(country="NG", city="Lagos", lat=6.52, lon=3.38, asn=64509)

SETTINGS: dict[str, Any] = {
    "event_types": [HAND, BG],
    "account_sync_hours": 100000,          # the copy of the accounts is the World's: never read from Graph
    "download_streams": 1,                 # one stream: the same order every time
    "download_seconds_per_scan": 0,        # no time limits (the machine's speed decides nothing) ...
    "rule_timeout_seconds": 0,             # ... unless a test sets them
    "scoring": {"lookup_asn_names": False, "trusted_asns": [],
                "extra_asns": {"64511": ["Example Hosting", "hosting"], "64512": ["Example VPS", "hosting"]}},
}


def guid(prefix: int, n: int) -> str:
    return f"{prefix:08d}-0000-4000-8000-{n:012d}"


@dataclass(frozen=True)
class Person:
    n: int

    @property
    def user_id(self) -> str:
        return guid(0, self.n)

    @property
    def upn(self) -> str:
        return f"user{self.n:02d}@contoso.com"

    @property
    def home_ip(self) -> str:
        return f"198.51.100.{10 + self.n}"

    @property
    def laptop(self) -> str:
        return guid(11111111, self.n)

    @property
    def phone(self) -> str:
        return guid(22222222, self.n)

    def info(self, **kw: Any) -> AccountInfo:
        return AccountInfo(**{"user_id": self.user_id, "upn": self.upn, "display_name": f"User {self.n:02d}",
                              "enabled": True, "created": "2024-01-01T00:00:00Z", "mfa_registered": True,
                              "mfa_methods": ["microsoftAuthenticatorPush"], **kw})


# ================================================================================================ the events
PUSH = ("Password", "Mobile app notification")      # a fresh MFA
CARRIED = ("Previously satisfied",)                 # carried by an earlier session
PASSWORD_ONLY = ("Password",)
UA_EDGE = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0 Edg/140.0"


def signin_row(sid: str, when: datetime, who: Person | None, kind: str = HAND, *, ip: str | None = None,
               place: dict | None = None, code: int = 0, steps: Iterable[str] | None = None, failed_step: str = "",
               device: str = "", device_name: str = "", os_: str = "Windows10", browser: str = "Edge 140.0",
               managed: bool = False, session: str = "", app: str = "Office 365", app_id: str = "",
               resource: str = "Office 365 Exchange Online", client: str = "Browser", user_agent: str = UA_EDGE,
               risk: str = "", risk_events: Iterable[str] = (), failure: str = "", requirement: str = "",
               correlation: str = "", upn: str | None = None, **extra: Any) -> dict:
    """A sign-in as Graph lists it (beta auditLogs/signIns)."""
    place = place or TORONTO
    steps = tuple(PUSH if steps is None and code == 0 else (steps or ()))
    details = [{"authenticationStepDateTime": iso(when), "authenticationMethod": m, "succeeded": True} for m in steps]
    if failed_step:
        details.append({"authenticationStepDateTime": iso(when), "authenticationMethod": failed_step, "succeeded": False})
    mfa = any(m not in ("Password",) for m in steps)
    row = {"id": sid, "createdDateTime": iso(when),
           "userId": who.user_id if who else "", "userPrincipalName": (who.upn if who else "") if upn is None else upn,
           "userDisplayName": f"User {who.n:02d}" if who else "", "userType": "member",
           "appDisplayName": app, "appId": app_id or "00000002-0000-0ff1-ce00-000000000000",
           "resourceDisplayName": resource, "ipAddress": ip or (who.home_ip if who else "192.0.2.1"),
           "location": {"city": place["city"], "countryOrRegion": place["country"],
                        "geoCoordinates": {"latitude": place["lat"], "longitude": place["lon"]}},
           "autonomousSystemNumber": place["asn"],
           "status": {"errorCode": code, "failureReason": failure or ("" if code == 0 else f"error {code}")},
           "clientAppUsed": client, "isInteractive": kind == HAND, "signInEventTypes": [kind],
           "deviceDetail": {"deviceId": device, "displayName": device_name, "operatingSystem": os_, "browser": browser,
                            "trustType": "Azure AD joined" if managed else "", "isCompliant": managed,
                            "isManaged": managed},
           "userAgent": user_agent, "sessionId": session, "correlationId": correlation or sid,
           "authenticationRequirement": requirement or ("multiFactorAuthentication" if mfa else "singleFactorAuthentication"),
           "authenticationDetails": details,
           "riskLevelDuringSignIn": risk or "none", "riskLevelAggregated": risk or "none",
           "riskState": "atRisk" if risk else "none", "riskEventTypes_v2": list(risk_events)}
    row.update(extra)
    return row


@dataclass
class Listed:
    """One log entry and its versions: (from when Graph lists it, the row it lists from then on) - the first is the
    entry as first listed; a later one replaces it (a completed record, a risk rating added afterwards)."""
    versions: list[tuple[datetime, dict]]
    kind: str = HAND            # the sign-in feed it is in ("" for an audit entry)

    @property
    def row(self) -> dict:
        return self.versions[-1][1]

    @property
    def listed(self) -> datetime:
        return self.versions[0][0]

    def at(self, clock: datetime) -> dict | None:
        found = None
        for when, row in self.versions:
            if when <= clock:
                found = row
        return found


@dataclass
class World:
    """The events of a scenario. ``start``: the warm-up scan (reads the baseline); ``end``: everything is listed by
    then (the one-scan run reads it all at that moment)."""
    start: datetime = BASE
    end: datetime | None = None
    signins: list[Listed] = field(default_factory=list)
    audits: list[Listed] = field(default_factory=list)
    accounts: list[AccountInfo] = field(default_factory=list)
    synced_at: datetime | None = None
    account_events: list[tuple[datetime, dict]] = field(default_factory=list)   # (listed, event) of the audit watch
    devices: dict[str, dict] = field(default_factory=dict)
    enabled_now: dict[str, list[tuple[datetime, bool]]] = field(default_factory=dict)  # user id -> what Entra says from when
    settings: dict[str, Any] = field(default_factory=dict)
    rules_off: set[str] = field(default_factory=set)
    _n: int = 0

    # ---------------------------------------------------------------- building
    def next_id(self, prefix: str = "s") -> str:
        self._n += 1
        return f"{prefix}-{self._n:05d}"

    def signin(self, when: datetime, who: Person | None, kind: str = HAND, *, late: float = 0.5,
               sid: str | None = None, **kw: Any) -> dict:
        """A sign-in listed ``late`` minutes after it happened (half a minute by default)."""
        row = signin_row(sid or self.next_id({HAND: "h", BG: "b", APP: "p"}[kind]), when, who, kind, **kw)
        self.signins.append(Listed([(when + timedelta(minutes=late), row)], kind))
        return row

    def relist(self, row: dict, at: datetime, **changes: Any) -> dict:
        """The same sign-in listed anew from ``at`` on with ``changes`` (Entra completed it, rated it later ...)."""
        for item in self.signins:
            if item.row["id"] == row["id"] and item.row["signInEventTypes"] == row["signInEventTypes"]:
                new = copy.deepcopy(item.row)
                new.update(changes)
                item.versions.append((at, new))
                return new
        raise KeyError(row["id"])

    def audit(self, when: datetime, activity: str, *, late: float = 2.0, aid: str | None = None, **kw: Any) -> dict:
        row = {"id": aid or self.next_id("a"), "activityDateTime": iso(when), "activityDisplayName": activity,
               "result": "success", "category": "UserManagement", "loggedByService": "Core Directory",
               "correlationId": aid or f"corr-{self._n}", "initiatedBy": {}, "targetResources": [],
               "additionalDetails": []}
        row.update(kw)
        self.audits.append(Listed([(when + timedelta(minutes=late), row)], ""))
        return row

    def person_baseline(self, who: Person, days: int = 10, place: dict | None = None, **kw: Any) -> None:
        """``days`` of the person's own sign-ins by hand, from home on the work laptop, the last one a day before
        the warm-up (read as the baseline, never judged)."""
        for d in range(days, 0, -1):
            for hour in (8, 13):
                when = (self.start - timedelta(days=d)).astimezone().replace(hour=hour, minute=30, second=0)
                when = when.astimezone(timezone.utc)
                if when > self.start - timedelta(hours=25):
                    continue
                self.signin(when, who, ip=who.home_ip, place=place or TORONTO, device=who.laptop,
                            device_name=f"LAPTOP-{who.n:02d}", managed=True, steps=CARRIED if hour == 13 else PUSH,
                            session=f"sess-{who.n}-{d}", late=0.2, **kw)
        if not any(a.user_id == who.user_id for a in self.accounts):
            self.accounts.append(who.info())

    # ---------------------------------------------------------------- what the scans will see
    def events_after(self, t: datetime) -> list[Listed]:
        return [e for e in self.signins + self.audits if e.listed > t]

    def listing_times(self) -> list[datetime]:
        """When something new is listed after the warm-up (each version), oldest first."""
        times = {when for e in self.signins + self.audits for when, _row in e.versions if when > self.start}
        times |= {when for when, _e in self.account_events if when > self.start}
        return sorted(times)

    def finish(self, after: timedelta = timedelta(minutes=5)) -> "World":
        if self.end is None:
            self.end = (self.listing_times() or [self.start])[-1] + after
        return self


# ================================================================================================ the fake Graph
_GE, _LE, _LT = (re.compile(rf"createdDateTime {op} (\S+)") for op in ("ge", "le", "lt"))
_AGE = re.compile(r"activityDateTime ge (\S+)")
_KIND = re.compile(r"t eq '(\w+)'")
_ID = re.compile(r"\bid eq '([^']+)'")
_USER = re.compile(r"userId eq '([^']+)'")
_EQ = re.compile(r"(\w+) eq '([^']*)'")


class FakeGraph:
    """Microsoft Graph as the plug-in asks it - only what is listed by ``clock``: the sign-in log (filters on time,
    kind, id, account, status), the audit log (time and ``field eq 'value'`` clauses: one value of any named),
    the tenant setting for reported prompts, one account, one device. ``page_size`` rows a page; ``on_page`` is called
    for every page of sign-ins served (a download clock moves with it)."""

    throttled = 0

    def __init__(self, world: World, page_size: int = 1000):
        self.world = world
        self.clock = world.start
        self.page_size = page_size
        self.on_page: Callable[[], None] | None = None
        self.asked: list[tuple[str, dict]] = []
        self.lock = threading.Lock()

    # ------------------------------------------------------------- the logs
    def _signins(self, flt: str) -> list[dict]:
        ge, le, lt = (parse_time(m.group(1)) if (m := r.search(flt)) else None for r in (_GE, _LE, _LT))
        kind = (m.group(1) if (m := _KIND.search(flt)) else HAND)
        sid = m.group(1) if (m := _ID.search(flt)) else None
        uid = m.group(1) if (m := _USER.search(flt)) else None
        ok_only = "status/errorCode eq 0" in flt
        out = []
        for e in self.world.signins:
            if e.kind != kind:
                continue
            row = e.at(self.clock)
            if row is None:
                continue
            t = parse_time(row["createdDateTime"])
            if (ge and t < ge) or (le and t > le) or (lt and t >= lt) or (sid and row["id"] != sid) \
                    or (uid and row["userId"] != uid) or (ok_only and row["status"]["errorCode"] != 0):
                continue
            out.append(row)
        return sorted(out, key=lambda r: (r["createdDateTime"], r["id"]), reverse=True)

    def _audits(self, flt: str) -> list[dict]:
        ge = parse_time(m.group(1)) if (m := _AGE.search(flt)) else None
        wanted: dict[str, set[str]] = {}
        for name, value in _EQ.findall(flt):
            wanted.setdefault(name, set()).add(value)
        out = []
        for e in self.world.audits:
            row = e.at(self.clock)
            if row is None or (ge and parse_time(row["activityDateTime"]) < ge):
                continue
            if all(str(row.get(name, "")) in values for name, values in wanted.items()):
                out.append(row)
        return sorted(out, key=lambda r: (r["activityDateTime"], r["id"]), reverse=True)

    def get_pages(self, path: str, params: dict | None = None, max_pages: int | None = None):
        params = dict(params or {})
        with self.lock:
            self.asked.append((path, params))
        flt = params.get("$filter", "")
        if path.endswith("auditLogs/signIns"):
            rows, signins = self._signins(flt), True
        elif path.endswith("auditLogs/directoryAudits"):
            rows, signins = self._audits(flt), False
        else:
            rows, signins = [], False
        size = self.page_size if signins else 999
        chunks = [rows[k:k + size] for k in range(0, len(rows), size)] or [[]]
        for n, chunk in enumerate(chunks, 1):
            if signins and self.on_page is not None:
                self.on_page()
            page = Page([copy.deepcopy(r) for r in chunk])
            page.more = n < len(chunks)
            page.cut = bool(page.more and max_pages and n >= max_pages)
            yield page
            if page.cut:
                return

    def get_all(self, path: str, params: dict | None = None, max_pages: int | None = None):
        for page in self.get_pages(path, params, max_pages):
            yield from page

    def get(self, path: str, params: dict | None = None) -> dict:
        params = dict(params or {})
        with self.lock:
            self.asked.append((path, params))
        if path.endswith("auditLogs/signIns"):
            return {"value": [copy.deepcopy(r) for r in self._signins(params.get("$filter", ""))]}
        if path == "/beta/policies/authenticationMethodsPolicy":
            return {"id": "authenticationMethodsPolicy", "reportSuspiciousActivitySettings": {
                "state": "enabled", "includeTarget": {"targetType": "group", "id": "all_users"}, "voiceReportingCode": 0}}
        if m := re.fullmatch(r"/v1\.0/users/([^/]+)", path):
            acct = next((a for a in self.world.accounts if a.user_id == m.group(1)), None)
            if acct is None:
                raise GraphError(404, "Request_ResourceNotFound", "no such user", path)
            enabled = acct.enabled
            for when, state in self.world.enabled_now.get(acct.user_id, []):
                if when <= self.clock:
                    enabled = state
            return {"id": acct.user_id, "accountEnabled": enabled, "userPrincipalName": acct.upn,
                    "displayName": acct.display_name}
        if path == "/v1.0/devices":
            wanted = re.search(r"deviceId eq '([^']+)'", params.get("$filter", ""))
            device = self.world.devices.get(wanted.group(1)) if wanted else None
            return {"value": [device] if device else []}
        raise GraphError(404, "Request_ResourceNotFound", f"not part of this test: {path}", path)

    def usage(self) -> str:
        return ""


class PageClock:
    """The clock a scan's reading is timed with (plugin.clock): it moves ``per_page`` seconds with every page of
    sign-ins Graph serves - a download time limit then cuts at the same page every time."""

    def __init__(self, per_page: float):
        self.now, self.per_page = 0.0, per_page

    def __call__(self) -> float:
        return self.now

    def move(self) -> None:
        self.now += self.per_page


# ================================================================================================ one RADAR
@dataclass
class ScanRecord:
    at: datetime
    found: dict[str, dict]               # key -> the finding in a comparable form
    popped: list[tuple[str, int, int]]   # what the alert store announced: (key, level, score)
    incomplete: list[str]
    again: bool


def shape(f: Any) -> dict:
    return {"rule": f.rule_id, "severity": int(Severity.parse(f.severity)), "score": f.score, "title": f.title,
            "summary": f.summary, "factors": [list(x) for x in f.factors], "fields": dict(f.fields),
            "evidence": sorted(json.dumps(r, sort_keys=True, default=str) for r in f.evidence), "signal": f.signal,
            "supersedes": list(getattr(f, "supersedes", []) or [])}


class Radar:
    """RADAR on a folder of its own: the sign-in plug-in, its state, its sign-in history and the alert store."""

    def __init__(self, folder: Path, world: World, settings: dict | None = None, page_size: int = 1000,
                 audit_first: bool = True, download_per_page: float = 0.0):
        self.folder = Path(folder)
        self.folder.mkdir(parents=True, exist_ok=True)
        self.world = world
        self.settings = copy.deepcopy({**SETTINGS, **world.settings, **(settings or {})})
        self.rules = frozenset(r.id for r in SignInThreatsPlugin.rules if r.default_enabled) - set(world.rules_off)
        self.graph = FakeGraph(world, page_size)
        self.audit_first = audit_first
        self.download_per_page = download_per_page
        self.data_dir = self.folder / "plugin-data" / PLUGIN
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.events_file = self.folder / "plugin-data" / "directory_audit" / "account_events.json"
        self.events_file.parent.mkdir(parents=True, exist_ok=True)
        if world.accounts:
            AccountDirectory({a.user_id: copy.deepcopy(a) for a in world.accounts},
                             world.synced_at or world.start - timedelta(hours=1)).save(self.data_dir / "accounts.json")
        self.scans: list[ScanRecord] = []
        self.restarts = 0
        self._open()

    def _open(self) -> None:
        self.store = Store(self.folder / "radar.db")
        self.center = AlertCenter(self.store)
        self.plugin = SignInThreatsPlugin()

    def restart(self) -> None:
        """RADAR closed and started again: a new plug-in object, a new alert store object on the same file."""
        self.restarts += 1
        self._open()

    def _write_events(self, at: datetime) -> None:
        """The audit watch's account events as its file holds them at ``at``: those it had read by then - its scan of
        the same minute ran before this one (audit_first) or after it."""
        shown = [e for listed, e in self.world.account_events if listed < at or (self.audit_first and listed == at)]
        self.events_file.write_text(json.dumps(shown), encoding="utf-8")

    def scan(self, at: datetime) -> ScanRecord:
        self.graph.clock = at
        self._write_events(at)
        if self.download_per_page:
            clock = PageClock(self.download_per_page)
            self.plugin.clock = clock
            self.graph.on_page = clock.move
        ctx = PluginContext(plugin_id=PLUGIN, graph=self.graph, settings=copy.deepcopy(self.settings),
                            enabled_rules=self.rules, state=PluginState(self.store, PLUGIN), data_dir=self.data_dir,
                            log=LOG, stop_event=threading.Event(), defer=True)
        with mock.patch.object(PluginContext, "now", lambda _self: at):
            findings = self.plugin.run(ctx)
            found = {}
            for f in findings:
                found.setdefault(f.key, shape(f))
            with self.center._lock, self.store.transaction():
                popped = self.center.ingest(PLUGIN, findings, Severity.LOW, now=at, quiet=[])
            ctx.delivered()
        record = ScanRecord(at, found, [(a.key, int(a.severity), a.score) for a in popped], list(ctx.incomplete),
                            bool(ctx.again))
        self.scans.append(record)
        return record

    def owes(self) -> bool:
        """Is anything left for a scan right after this one: sign-ins owed (backlog) or waiting to be judged?"""
        state = PluginState(self.store, PLUGIN)
        if any(state.get(f"backlog:{t}") for t in (HAND, BG, APP)):
            return True
        history = SignInHistory(self.data_dir / "signins.db")
        try:
            return history.waiting() > 0
        finally:
            history.close()

    def settle(self, at: datetime, most: int = 200) -> None:
        """Scans at ``at`` until nothing is owed: the first always, then while the last asked for more at once
        (ctx.again) or something is owed - as the app runs a scan again at once, or the next interval does."""
        for _ in range(most):
            record = self.scan(at)
            if not (record.again or (self.owes() and not record.incomplete)):
                return
        raise AssertionError(f"still owing after {most} scans at {at}")

    # ---------------------------------------------------------------- what it holds
    def end_state(self) -> dict:
        return end_state(self.store)

    def announced(self) -> list[tuple[datetime, str, int, int]]:
        return [(r.at, key, sev, score) for r in self.scans for key, sev, score in r.popped]

    def indicators(self) -> list[tuple]:
        history = SignInHistory(self.data_dir / "signins.db")
        try:
            return sorted((r[0], r[1], r[2], r[3], datetime.fromtimestamp(r[4], timezone.utc).isoformat())
                          for r in history.conn.execute("SELECT kind, value, source, user_id, ts FROM indicators"))
        finally:
            history.close()


def end_state(store: Store) -> dict:
    """The alert store in a comparable form: each alert (but when it was first and last stored, seen, dismissed - the
    times of the scans), the proof keys its findings carried, the ties between alerts (but when made)."""
    alerts = {}
    for r in store.query("SELECT * FROM alerts ORDER BY key"):
        alerts[r["key"]] = {
            "rule": r["rule_id"], "severity": r["severity"], "score": r["score"], "status": r["status"],
            "signal": r["signal"], "title": r["title"], "summary": r["summary"], "recommendation": r["recommendation"],
            "fields": json.loads(r["fields"]), "factors": json.loads(r["factors"]),
            "evidence": sorted(json.dumps(e, sort_keys=True) for e in json.loads(r["evidence"])),
            "occurred_at": r["occurred_at"], "subjects": json.loads(r["subjects"]), "links": json.loads(r["links"])}
    keys = sorted(tuple(r) for r in store.query("SELECT alert_key, kind, value, at, own, source FROM alert_keys"))
    ties = sorted((r["alert_key"], r["earlier_key"], r["kind"], r["value"], r["text"])
                  for r in store.query("SELECT * FROM alert_ties"))
    return {"alerts": alerts, "keys": keys, "ties": ties}


def merged_on_the_way(one: dict, other: dict) -> set[str]:
    """The alerts only one of two end states holds that are merged into an alert both hold (muted, the store's
    MERGED_KEY_FIELD naming it): no reminder of their own - the user sees the one they are merged into. One way told
    such an alert first and merged it when the finding that takes its place came; the other way never had it (the
    background activity from a new country, and the sign-in by hand there that takes its place: read by two scans or
    by one)."""
    both = set(one["alerts"]) & set(other["alerts"])
    out = set()
    for state, rest in ((one, other), (other, one)):
        for key, a in state["alerts"].items():
            if key not in rest["alerts"] and a["status"] == MUTED and a["fields"].get(MERGED_KEY_FIELD) in both:
                out.add(key)
    return out


def differences(one: dict, other: dict, ignore: Iterable[str] = (), merged_ok: bool = False) -> list[str]:
    """What differs between two end states, in words (empty: the same). ``ignore``: alert attributes left out.
    ``merged_ok``: what the user sees is compared - an alert only one way holds that is merged into one both hold
    (merged_on_the_way) is left out, with its proof keys and ties."""
    out = []
    skip = merged_on_the_way(one, other) if merged_ok else set()
    a = {k: v for k, v in one["alerts"].items() if k not in skip}
    b = {k: v for k, v in other["alerts"].items() if k not in skip}
    for key in sorted(set(a) - set(b)):
        out.append(f"only in the first: {key} ({a[key]['status']}, level {a[key]['severity']}, {a[key]['score']}): "
                   f"{a[key]['title']}")
    for key in sorted(set(b) - set(a)):
        out.append(f"only in the second: {key} ({b[key]['status']}, level {b[key]['severity']}, {b[key]['score']}): "
                   f"{b[key]['title']}")
    for key in sorted(set(a) & set(b)):
        for attr in a[key]:
            if attr in ignore or a[key][attr] == b[key][attr]:
                continue
            x, y = a[key][attr], b[key][attr]
            if attr == "evidence":
                x, y = (sorted(set(x) - set(y)), sorted(set(y) - set(x)))
                x = [_row_brief(r) for r in x]
                y = [_row_brief(r) for r in y]
            out.append(f"{key}: {attr}: {_brief(x)}  <>  {_brief(y)}")
    for name in ("keys", "ties"):
        x, y = ({row for row in map(tuple, state[name]) if not skip & set(row[:2] if name == "ties" else row[:1])}
                for state in (one, other))
        if x != y:
            out.append(f"{name}: only first {sorted(x - y)[:6]}  only second {sorted(y - x)[:6]}")
    return out


def _row_brief(text: str) -> str:
    r = json.loads(text)
    return " ".join(str(r.get(k, "")) for k in ("Time", "User", "IP address", "Sign-in ID", "Result") if r.get(k))[:120]


def _brief(value: Any) -> str:
    text = json.dumps(value, default=str) if not isinstance(value, str) else value
    return text if len(text) <= 400 else text[:400] + "..."


# ================================================================================================ runs and cuts
def one_scan(folder: Path, world: World, **kw: Any) -> Radar:
    """The reference: the warm-up scan, then one scan at the end that reads everything (and those right after it
    while it owes - a portion of a backlog, what waits to be judged)."""
    world.finish()
    radar = Radar(folder, world, **kw)
    radar.settle(world.start)
    radar.settle(world.end)
    return radar


def cut_run(folder: Path, world: World, times: Iterable[datetime], restart_before: Iterable[int] = (),
            **kw: Any) -> Radar:
    """The warm-up scan, a scan at each of ``times`` (each settled as the app would: a scan right after it while it
    asks for one), then the end. ``restart_before``: the scans (by their place in ``times``) RADAR is restarted before."""
    world.finish()
    radar = Radar(folder, world, **kw)
    radar.settle(world.start)
    restarts = set(restart_before)
    for n, at in enumerate(sorted(times)):
        if n in restarts:
            radar.restart()
        if world.start < at < world.end:
            record = radar.scan(at)
            if record.again:
                radar.settle(at)
    radar.settle(world.end)
    return radar


def gaps(world: World) -> list[datetime]:
    """A moment in each gap between two listing times after the warm-up (right after the earlier one): a scan there
    holds what was listed up to it and nothing of what comes after."""
    times = world.listing_times()
    out = []
    for a, b in zip(times, times[1:]):
        out.append(a + min(timedelta(seconds=20), (b - a) / 2))
    return out


def single_cuts(world: World) -> list[list[datetime]]:
    """Every way of cutting the events in two with one scan in between (N-1 / 1, ..., 1 / N-1)."""
    return [[t] for t in gaps(world)]


def seeded_cuts(world: World, count: int, seed: int = 0, most: int = 6) -> list[list[datetime]]:
    """``count`` random cuts (seeded): each 2 to ``most`` scans among the gaps, plus the finest cut (a scan after
    every listing) as the first."""
    rng = random.Random(seed)
    every = gaps(world)
    out = [every] if every else []
    for _ in range(count):
        if not every:
            break
        k = rng.randint(1, min(most, len(every)))
        out.append(sorted(rng.sample(every, k)))
    return out


def regular_cuts(world: World, minutes: Iterable[int] = (5, 10, 15)) -> list[list[datetime]]:
    """Scans every few minutes, as the app runs them, from the warm-up on (each interval, two phases)."""
    out = []
    for m in minutes:
        for phase in (0, m // 2):
            step = timedelta(minutes=m)
            t = world.start + timedelta(minutes=phase) + step
            times = []
            while t < world.end:
                times.append(t)
                t += step
            out.append(times)
    return out


@dataclass
class Verdict:
    """How cut runs compared with the one-scan run."""
    tried: int = 0
    failures: list[tuple[str, list[str]]] = field(default_factory=list)   # (which cut, what differs)

    def add(self, name: str, diffs: list[str]) -> None:
        self.tried += 1
        if diffs:
            self.failures.append((name, diffs))

    def report(self, limit: int = 4) -> str:
        lines = [f"{len(self.failures)} of {self.tried} cuts differ"]
        for name, diffs in self.failures[:limit]:
            lines.append(f"- {name}:")
            lines.extend(f"    {d}" for d in diffs[:8])
        return "\n".join(lines)


def describe_cut(world: World, times: Iterable[datetime]) -> str:
    return "scans at " + ", ".join(t.astimezone().strftime("%H:%M:%S") for t in sorted(times)) or "no scan between"


def announce_problems(cut: Radar, reference: Radar) -> list[str]:
    """Announcements: an alert the one-scan run announces is announced in the cut too; within the cut, an alert is
    announced again only rated worse than when it was announced before (a higher level, or High and 10 more)."""
    out = []
    ref_keys = {key for _at, key, _sev, _score in reference.announced() if _at >= reference.world.end}
    cut_announced: dict[str, list[tuple[datetime, int, int]]] = {}
    for at, key, sev, score in cut.announced():
        if at > cut.world.start:
            cut_announced.setdefault(key, []).append((at, sev, score))
    for key in sorted(ref_keys - set(cut_announced)):
        out.append(f"announced by the one-scan run, never by the cut: {key}")
    for key, items in cut_announced.items():
        for (t1, s1, p1), (t2, s2, p2) in zip(items, items[1:]):
            if not (s2 > s1 or (s1 == s2 == int(Severity.HIGH) and p2 >= p1 + 10)):
                out.append(f"announced again not worse: {key} {t1:%H:%M:%S} ({s1}, {p1}) -> {t2:%H:%M:%S} ({s2}, {p2})")
    return out


def compare_cuts(tmp: Path, world: World, cuts: Iterable[list[datetime]], ignore: Iterable[str] = (),
                 announcements: bool = True, restart: bool = False, reference: Radar | None = None,
                 merged_ok: bool = False, **kw: Any) -> Verdict:
    """Each cut against the one-scan run (end state and announcements; with ``restart``, RADAR restarted before every second
    scan: 5). ``merged_ok``: an alert a cut told and then merged into one the one-scan run holds too is no difference
    (differences)."""
    world.finish()
    reference = reference or one_scan(tmp / "one", world, **kw)
    want = reference.end_state()
    verdict = Verdict()
    for n, times in enumerate(cuts):
        times = sorted(times)
        radar = cut_run(tmp / f"cut{n}", world, times, restart_before=range(1, len(times), 2) if restart else (), **kw)
        diffs = differences(want, radar.end_state(), ignore, merged_ok)
        if announcements:
            diffs += announce_problems(radar, reference)
        verdict.add(describe_cut(world, times), diffs)
    return verdict


def reread_problems(radar: Radar, at: datetime) -> list[str]:
    """Re-read: one more scan that reads nothing new (the overlap reads again what was read) changes nothing and
    announces nothing."""
    before = radar.end_state()
    record = radar.scan(at)
    out = [f"announced on a re-read: {key} ({sev}, {score})" for key, sev, score in record.popped]
    out += differences(before, radar.end_state())
    return out


# ================================================================================================ scenario builders
PEOPLE = [Person(n) for n in range(1, 13)]
ATTACKER_UA = "python-requests/2.31.0"


def base_world(people: int = 6, **kw: Any) -> World:
    """``people`` accounts, each with ten days of its own sign-ins from home (read as the baseline)."""
    w = World(**kw)
    for p in PEOPLE[:people]:
        w.person_baseline(p)
    return w


def user_target(p: Person) -> dict:
    return {"id": p.user_id, "type": "User", "userPrincipalName": p.upn, "displayName": f"User {p.n:02d}"}


def by_user(p: Person, ip: str = "") -> dict:
    return {"user": {"id": p.user_id, "userPrincipalName": p.upn, "ipAddress": ip}}


def mfa_change(w: World, when: datetime, p: Person, ip: str, activity: str = "User registered security info",
               method: str = "Authenticator app", late: float = 2.0) -> dict:
    return w.audit(when, activity, late=late, loggedByService="Authentication Methods", category="UserManagement",
                   initiatedBy=by_user(p, ip), targetResources=[user_target(p)],
                   additionalDetails=[{"key": "AuthenticationMethod", "value": method}])


def report(w: World, when: datetime, p: Person, late: float = 2.0) -> dict:
    return w.audit(when, "Suspicious activity reported", late=late, loggedByService="Azure MFA",
                   category="UserManagement", initiatedBy=by_user(p), targetResources=[user_target(p)],
                   additionalDetails=[{"key": "AuthenticationMethod", "value": "PhoneAppNotification"}])


def pim(w: World, when: datetime, p: Person, ip: str = "", role: str = "Global Administrator", late: float = 2.0) -> dict:
    return w.audit(when, "Add member to role completed (PIM activation)", late=late, loggedByService="PIM",
                   category="RoleManagement", initiatedBy=by_user(p, ip),
                   targetResources=[{"id": "role-1", "type": "Role", "displayName": role}, user_target(p)])


def registered(w: World, when: datetime, p: Person, device_id: str, name: str = "DESKTOP-NEW", late: float = 2.0) -> dict:
    return w.audit(when, "Register device", late=late, loggedByService="Device Registration Service",
                   category="Device", initiatedBy=by_user(p), targetResources=[{"type": "Device", "displayName": name}],
                   additionalDetails=[{"key": "Device Id", "value": device_id}])


def failed_password(w: World, when: datetime, p: Person, ip: str, place: dict = AMSTERDAM, **kw: Any) -> dict:
    return w.signin(when, p, ip=ip, place=place, code=50126, steps=(), failed_step="Password",
                    **{"os_": "Linux", "browser": "", **kw})


def account_event(w: World, when: datetime, p: Person, enabled: bool, late: float = 5.0) -> None:
    """What the audit watch logs of the account being enabled / disabled (its account events file)."""
    w.account_events.append((when + timedelta(minutes=late), {
        "ts": when.isoformat(), "title": ENABLED if enabled else DISABLED, "kind": "account", "user_id": p.user_id,
        "upn": p.upn}))
