"""Scan cuts for the audit check (test tooling, no tests of its own): one fixed set of audit entries - each with the
time it happened and the time Graph lists it -, cut into scans in a given or seeded way, run through the real
DirectoryAuditPlugin against a stand-in for Graph and into a real AlertCenter / Store (a file in a temp folder), and
the outcome in a form that compares: what each scan announced, and what the store holds at the end.

The invariants it serves (see tests/test_scan_cuts_audit.py): the end state is the same as when ONE scan reads every
entry at the end; a scan that reads only what earlier scans read changes and announces nothing; an alert is announced
again only when the store's rule says it got worse; a restart between scans and the order of the two plug-ins' scans
change nothing. Example data only (contoso.com, documentation addresses, example GUIDs).

    world = World([make(1, "Add member to role", at=local(2026, 11, 3, 10, 5), targets=[role("Global Administrator"),
                                                                                       user("eve@contoso.com")])])
    one = run(world, one_scan(world), tmp_path / "one")
    cut = run(world, every(world, minutes=15), tmp_path / "cut")
    assert differences(one.end, cut.end) == []
"""
from __future__ import annotations

import json
import logging
import random
import re
import sqlite3
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path

from radar import account_events
from radar.alerts import AlertCenter
from radar.graph import Page
from radar.plugin_api import Finding, PluginContext, PluginState, Severity
from radar.plugins.directory_audit import DirectoryAuditPlugin
from radar.store import Store
from test_audit_watch_gaps import (ADMIN, EXCLUDED, GRAPH_SP, GROUP_NAMES, MFA_POLICY, ROLE_GROUP, ROLE_LISTS, Graph,
                                   group, holding, role, user)

__all__ = ["ADMIN", "EXCLUDED", "GRAPH_SP", "GROUP_NAMES", "MFA_POLICY", "ROLE_GROUP", "ROLE_LISTS", "group",
           "holding", "role", "user"]

LOG = logging.getLogger("scan_cuts_audit")


# ------------------------------------------------------------------------------------------------- time and entries
def local(*parts) -> datetime:
    """A local time of this machine (the audit check's days and weeks are local) as an aware UTC time."""
    return datetime(*parts).astimezone().astimezone(timezone.utc)


def stamp(when: datetime) -> str:
    return when.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def make(i, activity, *, at: datetime, who=ADMIN, ip=None, targets=(), category="RoleManagement", app=False,
         reason=None, details=None, service=None, result="success", sp_id=None) -> dict:
    """An audit entry as Graph lists it: ``i`` its id (e<i>), ``at`` when it happened, ``ip`` the address the actor
    acted from (initiatedBy.user.ipAddress)."""
    if app:
        by = {"app": {"displayName": who, **({"servicePrincipalId": sp_id} if sp_id else {})}}
    else:
        by = {"user": {"userPrincipalName": who, "id": f"id-{who.split('@')[0]}", **({"ipAddress": ip} if ip else {})}}
    out = {"id": f"e{i}", "activityDateTime": stamp(at), "activityDisplayName": activity, "category": category,
           "result": result, "initiatedBy": by, "correlationId": f"c{i}", "targetResources": list(targets)}
    if reason is not None:
        out["resultReason"] = reason
    if details:
        out["additionalDetails"] = [{"key": k, "value": v} for k, v in details.items()]
    if service:
        out["loggedByService"] = service
    return out


def when_of(audit: dict) -> datetime:
    return datetime.fromisoformat(audit["activityDateTime"].replace("Z", "+00:00"))


# ------------------------------------------------------------------------------------------------------------ world
@dataclass
class World:
    """What happens: the audit ``entries`` (each listed by Graph ``late`` after it happened, or at ``listed[id]``), the
    addresses the sign-in checks prove an attacker's (``hostile``: (address, when proven, what it was used in)), the
    findings the sign-in checks deliver (``signins``: (when, [Finding])), what Graph says of the role-assignable groups
    and their roles over time (``roles``: (from when, {listing: rows}); ``role_groups``: (from when, {id: name} or an
    error)), the Conditional Access policies. ``busy``: an unwatched change every five minutes moves the bookmark on
    (from ``busy_from`` for ``busy_hours``)."""
    entries: list[dict]
    listed: dict[str, datetime] = field(default_factory=dict)
    late: timedelta = timedelta(minutes=2)
    hostile: list[tuple[str, datetime, str]] = field(default_factory=list)
    signins: list[tuple[datetime, list[Finding]]] = field(default_factory=list)
    roles: list[tuple[datetime, dict]] = field(default_factory=list)
    role_groups: list[tuple[datetime, object]] = field(default_factory=list)
    policies: list[dict] = field(default_factory=lambda: [MFA_POLICY])
    busy: bool = False
    busy_from: datetime | None = None
    busy_hours: float = 0
    sps: dict = field(default_factory=dict)   # service principals by appId (lower case): the Assist API's for support cases

    def all_entries(self) -> list[dict]:
        if not self.busy:
            return list(self.entries)
        start = self.busy_from or min(when_of(e) for e in self.entries) - timedelta(hours=2)
        hours = self.busy_hours or ((max(when_of(e) for e in self.entries) - start).total_seconds() / 3600 + 4)
        return list(self.entries) + [
            make(900000 + k, "Update user", at=start + timedelta(minutes=5 * k), who="helpdesk@contoso.com",
                 category="UserManagement", targets=[user(f"filler{k}@contoso.com")])
            for k in range(int(hours * 12))]

    def listed_at(self, audit: dict) -> datetime:
        return self.listed.get(audit["id"], when_of(audit) + self.late)

    def start(self) -> datetime:
        return min(when_of(e) for e in self.entries)

    def end(self) -> datetime:
        times = [self.listed_at(e) for e in self.entries] + [t for _a, t, _r in self.hostile] + \
            [t for t, _f in self.signins]
        return max(times)


# ------------------------------------------------------------------------------------------- Graph, as it lists them
def _bounds(flt: str) -> list[tuple[str, str]]:
    return re.findall(r"activityDateTime (ge|le) (\S+?Z)", flt)


def _within(rows, flt):
    bounds = _bounds(flt)
    return [r for r in rows if all(r["activityDateTime"][:19] >= v[:19] if op == "ge" else r["activityDateTime"][:19]
                                   <= v[:19] for op, v in bounds)]


class AuditLog(Graph):
    """Graph as the audit check asks it, at ``clock``: an audit entry from when it is listed on, within the times the
    filter asks for, newest first (in pages of ``page_size`` when given: get_pages cuts after max_pages); the role
    groups and their roles as the world says they are at ``clock``."""

    def __init__(self, world: World, page_size: int | None = None):
        super().__init__()
        self.world = world
        self.entries = world.all_entries()
        self.clock = world.start()
        self.policies = list(world.policies)
        self.sps = dict(world.sps)
        self.page_size = page_size
        self.audit_reads = 0
        if page_size:
            self.get_pages = self._pages

    def get(self, path, params=None):
        if path == "/v1.0/servicePrincipals" and "appId eq '" in str((params or {}).get("$filter")):
            self.asked.append((path, dict(params or {})))
            return {"value": self.sps.get(params["$filter"].split("'")[1].lower(), [])}
        return super().get(path, params)

    def _at_clock(self, timeline, default):
        now = default
        for since, value in sorted(timeline, key=lambda tv: tv[0]):
            if since <= self.clock:
                now = value
        return now

    def get_all(self, path, params=None, max_pages=None):
        params = dict(params or {})
        flt = params.get("$filter", "")
        if path == "/v1.0/auditLogs/directoryAudits":
            self.asked.append((path, params))
            self.audit_reads += 1
            there = [e for e in self.entries if self.world.listed_at(e) <= self.clock]
            names = re.findall(r"activityDisplayName eq '([^']*)'", flt)
            services = re.findall(r"loggedByService eq '([^']*)'", flt)
            if names and "category eq" not in flt:
                there = [e for e in there if e["activityDisplayName"] in names]
            if services:
                there = [e for e in there if e.get("loggedByService") in services]
            yield from sorted(_within(there, flt), key=lambda e: e["activityDateTime"], reverse=True)
            return
        if path == "/v1.0/groups" and self.world.role_groups:
            self.role_groups = self._at_clock(self.world.role_groups, self.role_groups)
        if path in ROLE_LISTS and self.world.roles:
            self.roles = dict(self._at_clock(self.world.roles, self.roles))
        yield from super().get_all(path, params, max_pages)

    def _pages(self, path, params=None, max_pages=None):
        rows = list(self.get_all(path, params, max_pages))
        pages = [rows[k:k + self.page_size] for k in range(0, len(rows), self.page_size)] or [[]]
        for n, rows_of_page in enumerate(pages, 1):
            page = Page(rows_of_page)
            page.cut = bool(max_pages) and max_pages > 0 and n == max_pages and n < len(pages)
            yield page
            if page.cut:
                return


# ------------------------------------------------------------------------------------------------------- the run
_CLOCK: list[datetime] = [datetime(2026, 11, 3, tzinfo=timezone.utc)]


class _Context(PluginContext):
    """A scan's context whose now is the run's clock (dataclasses.replace keeps the class)."""

    def now(self) -> datetime:
        return _CLOCK[0]


@dataclass
class Scan:
    at: datetime
    found: dict[str, dict]            # key -> the finding as delivered (shape)
    announced: list[str]
    statuses: dict[str, tuple]        # key -> (status, severity, score, signal) after the scan
    kind: str = "audit"               # "audit" or "signin"


@dataclass
class Result:
    scans: list[Scan]
    end: dict
    state: dict
    reread_changes: list[str] = field(default_factory=list)   # scans that read nothing new but changed the store


def shape(f: Finding) -> dict:
    """A finding as it is delivered - everything the alert store is handed."""
    return json.loads(json.dumps({
        "rule": f.rule_id, "severity": int(f.severity), "score": f.score, "title": f.title, "summary": f.summary,
        "fields": f.fields, "factors": [list(x) for x in f.factors], "evidence": f.evidence, "signal": f.signal,
        "occurred": f.occurred_at.isoformat() if f.occurred_at else None, "subjects": sorted(f.subjects),
        "reopen": bool(f.new_entries_reopen), "supersedes": list(f.supersedes)}, default=str))


#: the columns of an alert that the store alone decides and that the end state compares (not: its id, when it was
#: first and last stored, what the user did)
COLUMNS = ("plugin_id", "rule_id", "severity", "title", "summary", "recommendation", "fields", "links", "occurred_at",
           "status", "score", "factors", "subjects", "signal")


def _decisions_named(rows: list[dict]) -> list[dict]:
    """The evidence rows with the hidden mark of their decision (alerts.DECISION_FIELD) written as what it stands for -
    the entries that are one decision (their Audit IDs) - and not as the mark itself: which mark a decision gets
    depends on which of its entries a scan read first, and only which entries are one decision is the store's
    business (alerts._unheld)."""
    members: dict[str, list[str]] = {}
    for r in rows:
        if r.get("_decision"):
            members.setdefault(r["_decision"], []).append(str(r.get("Audit ID") or r.get("Time")))
    return [{**r, "_decision": "+".join(sorted(members[r["_decision"]]))} if r.get("_decision") else r for r in rows]


def _latest_keys(rows) -> list[tuple]:
    """The proof keys an alert holds as one finding of all its entries carries them: one per kind, value, source and
    own, at its latest use (an alert stored by several scans keeps each scan's latest use besides: "keys_raw")."""
    latest: dict[tuple, str] = {}
    for alert_key, kind, value, at, own, source in rows:
        group = (alert_key, kind, value, own, source)
        latest[group] = max(latest.get(group, ""), at)
    return sorted((g[0], g[1], g[2], at, g[3], g[4]) for g, at in latest.items())


def snapshot(store: Store, feed: Path | None = None, strict_feed: bool = False) -> dict:
    """What the store holds, in a form that compares: {"alerts": {key: {column: value, "evidence": set of rows}},
    "keys": the proof keys at their latest use, "keys_raw": as stored, "ties": sorted ties (without when they were
    made), "feed": the live map's feed (strict_feed: with its bookkeeping)}."""
    alerts = {}
    for r in store.query("SELECT * FROM alerts ORDER BY key"):
        row = {c: r[c] for c in COLUMNS}
        for c in ("fields", "factors", "subjects", "links"):
            row[c] = json.loads(row[c] or "null")
        row["evidence"] = sorted(json.dumps(e, sort_keys=True)
                                 for e in _decisions_named(json.loads(r["evidence"] or "[]")))
        alerts[r["key"]] = row
    raw = [tuple(r) for r in store.query("SELECT alert_key, kind, value, at, own, source FROM alert_keys")]
    ties = sorted(tuple(r) for r in store.query("SELECT alert_key, earlier_key, kind, value, text FROM alert_ties"))
    events = account_events.load(feed) if feed is not None and feed.exists() else []
    if not strict_feed:
        events = [account_events.public(e) for e in events]
    else:  # (a line read again gets "_until" its own time: the same as none)
        events = [{k: v for k, v in e.items() if not (k == "_until" and v == e.get("ts"))} for e in events]
    return {"alerts": alerts, "keys": _latest_keys(raw), "keys_raw": sorted(raw), "ties": ties,
            "feed": sorted(json.dumps(e, sort_keys=True) for e in events)}


def differences(a: dict, b: dict, ignore: tuple[str, ...] = (), strict: tuple[str, ...] = ()) -> list:
    """What differs between two end states (snapshot): [(where, a's, b's)] - readable in an assertion. ``ignore``:
    columns or parts not compared; ``strict``: "keys_raw" compares the proof keys as stored, each scan's use."""
    out = []
    for key in sorted(set(a["alerts"]) | set(b["alerts"])):
        x, y = a["alerts"].get(key), b["alerts"].get(key)
        if x is None or y is None:
            out.append((key, "present" if x else "missing", "present" if y else "missing"))
            continue
        for column in [*COLUMNS, "evidence"]:
            if column in ignore:
                continue
            if x[column] != y[column]:
                if column == "evidence":
                    out.append((key, "evidence", sorted(set(x[column]) - set(y[column])),
                                sorted(set(y[column]) - set(x[column]))))
                elif column == "fields":
                    out.append((key, "fields", {k: x[column].get(k) for k in set(x[column]) | set(y[column])
                                                if x[column].get(k) != y[column].get(k)},
                                {k: y[column].get(k) for k in set(x[column]) | set(y[column])
                                 if x[column].get(k) != y[column].get(k)}))
                else:
                    out.append((key, column, x[column], y[column]))
    for part in ("keys", "ties", "feed", "keys_raw"):
        if part in ignore or (part == "keys_raw" and "keys_raw" not in strict):
            continue
        if a[part] != b[part]:
            out.append((part, sorted(set(a[part]) - set(b[part]), key=str), sorted(set(b[part]) - set(a[part]), key=str)))
    return out


class Runner:
    """The audit check with its state kept from scan to scan, as in the app: plug-in state and alerts in one store
    file, the sign-in checks' attacker addresses in their history next to it."""

    def __init__(self, world: World, folder: Path, settings: dict | None = None, page_size: int | None = None,
                 rules: frozenset[str] | None = None):
        self.world, self.folder = world, Path(folder)
        self.folder.mkdir(parents=True, exist_ok=True)
        self.graph = AuditLog(world, page_size)
        self.settings = {**DirectoryAuditPlugin.default_settings, "app_origin_lookup": False, **(settings or {})}
        self.rules = rules if rules is not None else frozenset(r.id for r in DirectoryAuditPlugin.rules
                                                               if r.default_enabled)
        self.data_dir = self.folder / "directory_audit"
        self.data_dir.mkdir(exist_ok=True)
        self.db = self.folder / "radar.db"
        self.proven: set[tuple[str, datetime]] = set()
        self.start()

    def start(self) -> None:
        """RADAR started: a new plug-in object, the store opened again, a new alert center on it."""
        self.plugin = DirectoryAuditPlugin()
        self.store = Store(self.db)
        self.center = AlertCenter(self.store)

    def restart(self) -> None:
        self.store.close()
        self.start()

    def close(self) -> None:
        self.store.close()

    def _prove(self, now: datetime) -> None:
        """The sign-in checks' history as of ``now``: the attacker addresses proven by then (each written when its
        proof came - the audit check reads those whose time has come, as from the real history)."""
        due = [(a, t, why) for a, t, why in self.world.hostile if t <= now and (a, t) not in self.proven]
        if not due:
            return
        from radar.plugins.signin_threats.history import SignInHistory
        from radar.plugins.signin_threats.indicators import Indicator
        path = self.folder / "signin_threats" / "signins.db"
        path.parent.mkdir(exist_ok=True)
        history = SignInHistory(path)
        try:
            history.add_indicators([Indicator("ip", a, "session_theft", why, 25, "u-victim", "victim@contoso.com", t,
                                              t + timedelta(days=7)) for a, t, why in due])
        finally:
            history.close()
        self.proven |= {(a, t) for a, t, _w in due}

    def scan(self, at: datetime) -> Scan:
        self.graph.clock = _CLOCK[0] = at
        self._prove(at)
        ctx = _Context(plugin_id="directory_audit", graph=self.graph, settings=self.settings, enabled_rules=self.rules,
                       state=PluginState(self.store, "directory_audit"), data_dir=self.data_dir, log=LOG)
        found = self.plugin.run(ctx)
        popped = self.center.ingest("directory_audit", found, Severity.LOW, now=at, quiet=[])
        return Scan(at, {f.key: shape(f) for f in found}, sorted(a.key for a in popped), self.statuses())

    def deliver_signins(self, at: datetime, findings: list[Finding]) -> Scan:
        _CLOCK[0] = at
        popped = self.center.ingest("signin_threats", [_copy(f) for f in findings], Severity.LOW, now=at, quiet=[])
        return Scan(at, {f.key: shape(f) for f in findings}, sorted(a.key for a in popped), self.statuses(), "signin")

    def statuses(self) -> dict:
        return {r["key"]: (r["status"], r["severity"], r["score"], r["signal"])
                for r in self.store.query("SELECT key, status, severity, score, signal FROM alerts")}

    def snapshot(self, strict_feed: bool = False) -> dict:
        return snapshot(self.store, self.data_dir / account_events.FILE, strict_feed)

    def state(self) -> dict:
        return {r["key"]: json.loads(r["value"]) for r in self.store.query(
            "SELECT key, value FROM kv WHERE namespace='plugin:directory_audit'")}


def _copy(f: Finding) -> Finding:
    """The same finding again (the store may change what it is handed)."""
    return Finding(**{k: (json.loads(json.dumps(v, default=str)) if k in ("fields", "evidence") else
                          list(v) if isinstance(v, list) else v) for k, v in vars(f).items()})


def run(world: World, scans: list[datetime], folder: Path, *, settings: dict | None = None, page_size=None,
        restarts: tuple | set = (), signin_first: bool = True, check_reread: bool = False,
        strict_feed: bool = False, rules: frozenset[str] | None = None) -> Result:
    """The world through the scans at ``scans`` (times), each delivered to the alert store as the app delivers it;
    the sign-in checks' deliveries at their times in between (at the same time as an audit scan: before it when
    ``signin_first``). ``restarts``: the indexes of the scans before which RADAR is closed and started again.
    ``check_reread``: a scan before which nothing new was listed, proven or delivered must leave the store as it was."""
    runner = Runner(world, folder, settings, page_size, rules)
    try:
        timeline = [(t, 0 if signin_first else 1, "signin", fs) for t, fs in world.signins] + \
                   [(t, 1 if signin_first else 0, "audit", n) for n, t in enumerate(sorted(scans))]
        out, reread = [], []
        last_audit = None
        for at, _order, kind, what in sorted(timeline, key=lambda x: (x[0], x[1])):
            if kind == "signin":
                out.append(runner.deliver_signins(at, what))
                continue
            if what in restarts:
                runner.restart()
            quiet = check_reread and last_audit is not None and not any(
                last_audit < world.listed_at(e) <= at for e in runner.graph.entries) and not any(
                last_audit < t <= at for _a, t, _w in world.hostile) and not any(
                last_audit < t <= at for t, _f in world.signins)
            before = runner.snapshot() if quiet else None
            scan = runner.scan(at)
            if quiet:
                after = runner.snapshot()
                if before != after or scan.announced:
                    reread.append((at, scan.announced, differences(before, after)))
            out.append(scan)
            last_audit = at
        return Result(out, runner.snapshot(strict_feed), runner.state(), reread)
    finally:
        runner.close()


# --------------------------------------------------------------------------------------------------------- the cuts
def first_scan(world: World) -> datetime:
    """A scan before anything happened: it sets the bookmark (and reads the backfills once) in every run alike."""
    return world.start() - timedelta(minutes=7)


def one_scan(world: World, end: datetime | None = None) -> list[datetime]:
    """The reference: a scan before the world, then ONE scan that reads all of it at the end."""
    return [first_scan(world), end or world.end() + timedelta(minutes=5)]


def every(world: World, minutes: float = 15, offset: float = 0, end: datetime | None = None) -> list[datetime]:
    """Scans every ``minutes`` from the first scan on (``offset`` minutes later), up to and including the end."""
    start, end = first_scan(world), end or world.end() + timedelta(minutes=5)
    out, at = [start], start + timedelta(minutes=offset or minutes)
    while at < end:
        out.append(at)
        at += timedelta(minutes=minutes)
    return out + [end]


def at_times(world: World, *times: datetime, end: datetime | None = None) -> list[datetime]:
    """The first scan, scans at ``times``, and the scan at the end."""
    end = end or world.end() + timedelta(minutes=5)
    return sorted({first_scan(world), *times, end})


def seeded(world: World, seed: int, most: int = 12, end: datetime | None = None) -> list[datetime]:
    """A seeded cut: the first scan, the end, and between them 1..``most`` scans at random times - some of them
    right after an entry is listed (the moments where a cut matters)."""
    rng = random.Random(seed)
    start, end = first_scan(world), end or world.end() + timedelta(minutes=5)
    span = (end - start).total_seconds()
    times = {start + timedelta(seconds=rng.uniform(1, span - 1)) for _ in range(rng.randint(1, most))}
    listings = sorted({world.listed_at(e) for e in world.entries})
    for when in rng.sample(listings, min(len(listings), rng.randint(0, 4))):
        times.add(when + timedelta(seconds=rng.choice([0, 1, 30, 60])))
    return sorted({start, end} | {t.replace(microsecond=0) for t in times if start < t < end})


def announcement_problems(one: Result, cut: Result) -> list:
    """Announcements: every alert the one-scan run announces is announced in the cut run; the cut run announces an alert
    again only when the store's rule says it got worse (a higher level, or High already and 10 points more)."""
    problems = []
    told_one = {k for s in one.scans for k in s.announced}
    told_cut = {k for s in cut.scans for k in s.announced}
    problems += [("never announced", k) for k in sorted(told_one - told_cut)]
    seen: dict[str, tuple] = {}
    told: set[str] = set()
    for s in cut.scans:
        for key in s.announced:
            if key in told:
                status, sev, score, _signal = seen.get(key, ("", 0, 0, ""))
                _st, sev_now, score_now, _sig = s.statuses[key]
                if not (sev_now > sev or (sev >= Severity.HIGH and score_now >= score + 10)):
                    problems.append(("announced again, not worse", key, s.at.isoformat(), (status, sev, score),
                                     s.statuses[key]))
            told.add(key)
        seen.update(s.statuses)
    return problems


def compare(world: World, cut: list[datetime], folder: Path, **kw) -> tuple[Result, Result, list, list]:
    """The world read by one scan at the end and by the cut ``cut``: (one, cut, end-state differences, announcement
    problems)."""
    one = run(world, one_scan(world, cut[-1] if cut else None), folder / "one", **{k: v for k, v in kw.items()
                                                                                   if k in ("settings", "rules")})
    other = run(world, cut, folder / "cut", **kw)
    return one, other, differences(one.end, other.end), announcement_problems(one, other)


def signin_finding(key: str, upn: str, at: datetime, score=70, rule="unfamiliar_signin", title=None, **kw) -> Finding:
    """A finding of the sign-in checks about ``upn`` (a partner of the audit check's signals, an alert a response
    answers)."""
    from radar.plugins.signin_threats.scoring import severity_for
    return Finding(key=key, title=title or f"Unfamiliar sign-in: {upn}", severity=severity_for(score), score=score,
                   rule_id=rule, occurred_at=at, fields={"User": upn}, subjects=[upn],
                   factors=[(score, "An unfamiliar sign-in")],
                   evidence=[{"Time": at.strftime("%Y-%m-%d %H:%M:%S"), "Sign-in ID": f"s-{key}"}], **kw)
