"""A scan's time, and what it reads (1.0.15 review: findings n4, n6, n7, n8, n20, n23, n25, n30).

- A step after the checks that runs out of their time - remembering the attacker addresses the findings prove,
  recording what the findings saw - is handled as a check that runs out of it: the first time, the scan is incomplete
  and its sign-ins are judged again; from the second time in a row on, the scan is complete without it. Either way
  the user is told which step and why.
- What an incomplete scan cannot keep is not written: an application sign-in it read is counted by the scan that keeps
  it, once; a finding whose keys were not worked out is not tied by time alone to an earlier step.
- Sign-ins a scan did not read are owed: by hand however old they are (as far back as Entra keeps them), the others
  back to non_interactive_backlog_days - and what a scan's own reading leaves within the catch-up hours always.
- Background sign-ins read during a catch-up are kept until they are judged, not until the catch-up is over.
- "Reading is behind" counts the application sign-ins that are owed too.
- A delivered scan writes what it held back before it ticks its sign-ins off.

Made-up data only (contoso.com, 198.51.100.0/24, 203.0.113.0/24, made-up GUIDs)."""
import logging
import sqlite3
import threading
import time
from datetime import datetime, timedelta, timezone
from unittest import mock

import pytest

from radar import timefmt
from radar.alerts import AlertCenter
from radar.config import ConfigManager
from radar.plugin_api import Finding, Severity, StagedState
from radar.plugin_manager import PluginManager
from radar.plugins.signin_threats import SignInThreatsPlugin, apps, indicators, proofkeys, rules
from radar.plugins.signin_threats import plugin as plugin_mod
from radar.plugins.signin_threats.history import SignInHistory
from radar.plugins.signin_threats.models import graph_time, parse_time
from radar.store import Store
from test_account_enabled_again import context
from test_download_bounds import BG, HAND, Clock, Radar, Server, per_page, row
from test_download_bounds import NOW as READ_NOW
from test_registrations_rejudged import Graph as RegistrationGraph
from test_registrations_rejudged import home, noon, plugin_setup, registration, registration_findings
from test_registrations_rejudged import scan as registration_scan

PLUGIN = "signin_threats"
NOW = datetime.now(timezone.utc)
LIMIT = 0.3           # seconds a check - and a step after the checks - has in these tests
PAST = LIMIT + 0.15   # ... and how long a slow one takes before it asks the history again


# ------------------------------------------------------------------------------------------------ helpers
def raw(sid, minutes_ago, user, upn, ip, **extra):
    when = (NOW - timedelta(minutes=minutes_ago)).strftime("%Y-%m-%dT%H:%M:%S.1234567Z")
    out = {"id": sid, "createdDateTime": when, "userId": user, "userPrincipalName": upn, "ipAddress": ip,
           "status": {"errorCode": 0}, "location": {"countryOrRegion": "CA", "city": "Toronto"},
           "clientAppUsed": "Browser", "isInteractive": True, "appDisplayName": "Office 365"}
    out.update(extra)
    return out


class Graph:
    """Microsoft's sign-in log with these sign-ins by hand on one page, these of applications on another - and
    nothing else."""

    def __init__(self, rows=(), app_rows=()):
        self.rows, self.app_rows = list(rows), list(app_rows)

    def get_pages(self, path, params=None, max_pages=None):
        flt = (params or {}).get("$filter", "")
        if "auditLogs/signIns" in path and "'interactiveUser'" in flt and self.rows:
            yield self.rows
        elif "auditLogs/signIns" in path and "'servicePrincipal'" in flt and self.app_rows:
            yield self.app_rows

    def get(self, path, params=None):
        return {"value": []}


def manager(tmp_path, **settings):
    cfg = ConfigManager(tmp_path / "config.json")
    pm = PluginManager(cfg, Store(":memory:"), graph_factory=Graph, user_dir=tmp_path / "plugins",
                       stop_event=threading.Event())
    pm.discover()
    for name, value in settings.items():
        cfg.set("plugins", PLUGIN, "settings", name, value=value)
    return pm


def scan(pm, graph):
    ctx = pm.build_context(PLUGIN)
    ctx.graph = graph
    return ctx, SignInThreatsPlugin().run(ctx)


def rules_with(monkeypatch, **evaluate):
    """The scan's checks: only these, each by the id of a real one (its name, its switch)."""
    monkeypatch.setattr(plugin_mod, "RULES", [rules.RuleDef(rd.meta, evaluate[rd.meta.id]) for rd in rules.RULES
                                              if rd.meta.id in evaluate])


def history_of(ctx):
    return SignInHistory(ctx.data_dir / "signins.db")


def waiting(ctx):
    h = history_of(ctx)
    try:
        return h.pending()[0]
    finally:
        h.close()


def remembered(ctx):
    h = history_of(ctx)
    try:
        return {i.value for i in h.indicators(datetime.now(timezone.utc))}
    finally:
        h.close()


def said(texts, *words):
    """The lines that name all these words (case aside)."""
    return [t for t in texts if all(w.lower() in t.lower() for w in words)]


# ======================================================================== n6: remembering attacker addresses
ATTACKER = "203.0.113.66"
# scan 1: alice's session is stolen and used from the attacker's address (and carol signs in from elsewhere)
THEFT = [raw("theft-1", 12, "u-alice", "alice@contoso.com", ATTACKER),
         raw("other-1", 11, "u-carol", "carol@contoso.com", "198.51.100.20")]
# scan 2: bob signs in from that same address
THEFT_AND_BOB = THEFT + [raw("bob-1", 3, "u-bob", "bob@contoso.com", ATTACKER)]


def session_theft(rc):
    """Stands in for the session-theft check: alice's sign-in from the attacker's address is a stolen session."""
    return [Finding(key="theft|alice", title="Stolen session: alice@contoso.com", rule_id="session_theft",
                    severity=Severity.HIGH, score=80, factors=[(80, "session used from a new address")],
                    occurred_at=s.created, subjects=[s.upn], evidence=rules._evidence([s]))
            for s in rc.new if s.id == "theft-1"]


def slow_networks(monkeypatch, slow):
    """Working out the networks that only guess (indicators.derive_networks - the tenant's failed passwords of a week)
    takes longer than the step's time while ``slow[0]``: the next question to the history is stopped."""
    real = indicators.derive_networks

    def derive_networks(rc):
        if slow[0]:
            time.sleep(PAST)
        return real(rc)

    monkeypatch.setattr(indicators, "derive_networks", derive_networks)


def test_n6_an_attacker_address_whose_remembering_ran_out_of_time_is_remembered_by_the_next_scan(tmp_path,
                                                                                                monkeypatch):
    rules_with(monkeypatch, session_theft=session_theft)
    slow = [True]
    slow_networks(monkeypatch, slow)
    pm = manager(tmp_path, rule_timeout_seconds=LIMIT)
    ctx1, found1 = scan(pm, Graph(THEFT))
    assert "theft|alice" in [f.key for f in found1]                    # the alert goes out all the same
    slow[0] = False                                                    # the next scan has all the time it needs
    ctx2, found2 = scan(pm, Graph(THEFT_AND_BOB))
    # the address alice's stolen session came from is remembered, and bob's sign-in from it is reported
    assert ATTACKER in remembered(ctx2), "the attacker address scan 1 proved was never remembered"
    assert [f for f in found2 if f.rule_id == "hostile_reuse"], "no 'Known attacker address reused' for bob"
    # because the first time is handled as a check's: the scan was incomplete and said why, nothing was ticked off
    assert said(ctx1.incomplete, "attacker address", f"{LIMIT:g} s"), ctx1.incomplete
    assert not ctx1.failing
    assert not ctx2.incomplete and not ctx2.failing and waiting(ctx2) == []


def test_n6_the_second_time_in_a_row_the_scan_is_complete_without_it_and_the_user_is_told(tmp_path, monkeypatch):
    rules_with(monkeypatch, session_theft=session_theft)
    slow = [True]
    slow_networks(monkeypatch, slow)
    pm = manager(tmp_path, rule_timeout_seconds=LIMIT)
    ctx1, _ = scan(pm, Graph(THEFT))
    assert said(ctx1.incomplete, "attacker address"), ctx1.incomplete   # once: the sign-ins are judged again
    ctx2, found2 = scan(pm, Graph(THEFT))
    assert "theft|alice" in [f.key for f in found2]
    assert not ctx2.incomplete and said(ctx2.failing, "attacker address", f"{LIMIT:g} s"), ctx2.failing
    assert waiting(ctx2) == []                                          # complete without it
    # what the findings prove is stored before the networks are worked out: running out of time there costs those
    assert ATTACKER in remembered(ctx2)
    slow[0] = False                                                     # it gets through again: nothing is said
    ctx3, _ = scan(pm, Graph(THEFT))
    assert not ctx3.incomplete and not ctx3.failing


# ======================================================================== n7: recording what the findings saw
HOME, MFA_STOP = "198.51.100.10", "203.0.113.50"
ALICE = "alice@contoso.com"
# alice works from home - for days; then somebody with her password is stopped at MFA from an address foreign to her,
# and three hours later she signs in at home herself
ALICE_ROWS = ([raw(f"home{d}", 60 * 24 * d, "u-alice", ALICE, HOME, sessionId=f"old{d}") for d in range(1, 6)]
              + [raw("att-1", 60 * 4, "u-alice", ALICE, MFA_STOP, sessionId="att-session",
                     status={"errorCode": 500121}, location={"countryOrRegion": "NL", "city": "Amsterdam"}),
                 raw("home-now", 60, "u-alice", ALICE, HOME, sessionId="home-session")])


def alices_steps(rc):
    """Stands in for the checks, in this order: A - the password right, stopped at MFA (stage 2, Medium); B - her own
    sign-in at home, rated risky by Entra (stage 3, Low on its own)."""
    out = []
    for s in rc.new:
        if s.id == "att-1":
            out.append(Finding(key="pnc|alice", rule_id="password_not_completed", severity=Severity.MEDIUM, score=55,
                               title="Password right, stopped at MFA: alice", factors=[(55, "right password")],
                               occurred_at=s.created, subjects=[ALICE], fields={"User": ALICE},
                               evidence=rules._evidence([s])))
    for s in rc.new:
        if s.id == "home-now":
            out.append(Finding(key="risky|alice", rule_id="risky_signin", severity=Severity.LOW, score=30,
                               title="Risky sign-in: alice", factors=[(30, "Entra rated it medium")],
                               occurred_at=s.created, subjects=[ALICE], fields={"User": ALICE},
                               evidence=rules._evidence([s])))
    return out


def slow_keys(monkeypatch, slow):
    """Working out the keys of A takes the step's time while ``slow[0]`` (the first findings of a large scan): B's
    first question to the history is stopped."""
    real = proofkeys.Judge.keys_of

    def keys_of(self, f):
        out = real(self, f)
        if slow[0] and f.key == "pnc|alice":
            time.sleep(PAST)
        return out

    monkeypatch.setattr(proofkeys.Judge, "keys_of", keys_of)


def test_n7_a_step_whose_keys_ran_out_of_time_is_not_tied_by_time_and_its_keys_come_with_the_next_scan(tmp_path,
                                                                                                     monkeypatch):
    rules_with(monkeypatch, password_not_completed=alices_steps)
    slow = [True]
    slow_keys(monkeypatch, slow)
    pm = manager(tmp_path, rule_timeout_seconds=LIMIT)
    alerts = AlertCenter(Store(":memory:"))
    ctx1, found1 = scan(pm, Graph(ALICE_ROWS))
    alerts.ingest(PLUGIN, found1, now=datetime.now(timezone.utc))           # (what the app does with them)
    made = [(t.kind, t.text) for t in alerts.ties_of("risky|alice")]
    assert made == [], f"alice's own sign-in at home was tied to the attack because its keys were not worked out: {made}"
    # the first time is handled as a check's: the scan is incomplete and says why
    assert said(ctx1.incomplete, f"{LIMIT:g} s") and not ctx1.failing, ctx1.incomplete
    assert waiting(ctx1)
    slow[0] = False
    ctx2, found2 = scan(pm, Graph(ALICE_ROWS))
    assert not ctx2.incomplete and not ctx2.failing
    (b,) = [f for f in found2 if f.key == "risky|alice"]
    assert b.keys and all(k.own for k in b.keys if k.kind in ("address", "session")), b.keys   # her own place
    alerts.ingest(PLUGIN, found2, now=datetime.now(timezone.utc))
    assert alerts.ties_of("risky|alice") == []
    assert {a.key: a.score for a in alerts.recent()}["risky|alice"] == 30


def test_n7_the_second_time_in_a_row_the_scan_is_complete_without_them_and_the_user_is_told(tmp_path, monkeypatch):
    rules_with(monkeypatch, password_not_completed=alices_steps)
    slow = [True]
    slow_keys(monkeypatch, slow)
    pm = manager(tmp_path, rule_timeout_seconds=LIMIT)
    ctx1, _ = scan(pm, Graph(ALICE_ROWS))
    assert said(ctx1.incomplete, f"{LIMIT:g} s") and not ctx1.failing, ctx1.incomplete
    ctx2, found2 = scan(pm, Graph(ALICE_ROWS))
    assert {f.key for f in found2} >= {"pnc|alice", "risky|alice"}       # the alerts go out
    assert not ctx2.incomplete and said(ctx2.failing, f"{LIMIT:g} s"), ctx2.failing
    assert waiting(ctx2) == []
    # ... B marked as not worked out - it says nothing about where it came from (radar.ties: no tie in time) -, A not
    by_key = {f.key: f for f in found2}
    assert proofkeys.NOT_WORKED_OUT in by_key["risky|alice"].keys
    assert proofkeys.NOT_WORKED_OUT not in by_key["pnc|alice"].keys and by_key["pnc|alice"].keys
    alerts = AlertCenter(Store(":memory:"))                               # ... and the alert store keeps the mark
    alerts.ingest(PLUGIN, found2, now=datetime.now(timezone.utc))
    assert proofkeys.NOT_WORKED_OUT in alerts.keys_of("risky|alice")
    slow[0] = False
    ctx3, _ = scan(pm, Graph(ALICE_ROWS))
    assert not ctx3.incomplete and not ctx3.failing


# ======================================================================== n8: the per-app counters
APP = "0b0e7a52-1111-4c3d-8e9f-00000000abcd"
USERS = [raw(f"u-{i}", 10 + i, f"u{i}", f"user{i}@contoso.com", "198.51.100.20") for i in range(3)]
# 30 failed sign-ins of one application with an invalid secret - fewer than the 50 a week that make an alert
APP_ROWS = [{"id": f"sp-{i}", "createdDateTime": (NOW - timedelta(minutes=5 + i * 0.1)).strftime("%Y-%m-%dT%H:%M:%S.1234567Z"),
             "appDisplayName": "Payroll Sync", "appId": APP, "servicePrincipalId": APP, "ipAddress": "198.51.100.77",
             "location": {"countryOrRegion": "CA"}, "status": {"errorCode": 7000215},
             "servicePrincipalCredentialKeyId": "", "clientCredentialType": "clientSecret",
             "resourceDisplayName": "Microsoft Graph"} for i in range(30)]


def test_n8_an_application_sign_in_read_by_an_incomplete_scan_is_counted_once(tmp_path, monkeypatch):
    slow = [True]

    def brute_force(rc):  # slow once: the first scan is incomplete
        if slow[0]:
            time.sleep(PAST)
            rc.history.query(limit=1)
        return []

    rules_with(monkeypatch, brute_force=brute_force)
    pm = manager(tmp_path, rule_timeout_seconds=LIMIT)
    ctx1, _ = scan(pm, Graph(USERS, APP_ROWS))
    assert ctx1.incomplete
    slow[0] = False
    ctx2, found2 = scan(pm, Graph(USERS, APP_ROWS))
    assert not ctx2.incomplete
    raised = [(f.title, f.fields.get("Failures this week")) for f in found2 if f.key.startswith("appfail|")]
    assert raised == [], f"30 failures were counted twice and raised an alert: {raised}"
    h = history_of(ctx2)
    try:
        counted = sum(n for _code, n, *_rest in apps.AppStore(h.conn).failures(APP, apps._week(NOW)))
    finally:
        h.close()
    assert counted == 30


# ======================================================================== n4, n20: what is owed is read
def hand_rows(days, per_day=2):
    """``per_day`` sign-ins by hand a day for ``days`` days."""
    step = 24 / per_day
    return [row(i, READ_NOW - timedelta(hours=step * i + 1), HAND) for i in range(per_day * days)]


def never_read(tmp_path, rows, kind, off, first_seconds, **settings):
    """The PC was off for ``off``; the first scan after it reads with ``first_seconds`` (each page takes 10 s), the five
    after it with all the time they want. The sign-ins never read."""
    server = Server(rows, size=2)
    radar = Radar(tmp_path, server, event_types=[kind], download_streams=1, download_seconds_per_scan=first_seconds,
                  **settings)
    radar.state.set(f"checkpoint:{kind}", (READ_NOW - off).isoformat())
    clock = Clock()
    server.hook = per_page(clock, 10, kind)
    radar.download(READ_NOW, clock)
    server.hook = None
    radar.set(download_seconds_per_scan=0)
    for k in range(1, 6):
        radar.download(READ_NOW + timedelta(minutes=10 * k))
    return {r["id"] for r in rows} - radar.stored()[0]


def test_n4_sign_ins_by_hand_of_ten_days_off_that_a_scan_had_no_time_for_are_read_by_the_next_ones(tmp_path):
    never = never_read(tmp_path, hand_rows(10), HAND, timedelta(days=10), 45)
    assert not never, f"{len(never)} sign-ins by hand never read: {sorted(never)}"


def test_n4_sign_ins_by_hand_are_owed_with_backlog_days_0_too(tmp_path):
    never = never_read(tmp_path, hand_rows(2, per_day=6), HAND, timedelta(days=2), 25, non_interactive_backlog_days=0)
    assert not never, f"{len(never)} sign-ins by hand never read: {sorted(never)}"


def test_n20_background_sign_ins_of_the_catch_up_hours_a_scan_had_no_time_for_are_read_with_backlog_days_0(tmp_path):
    # the last two hours, one every ten minutes: within the catch-up hours (6), nothing older than them
    rows = [row(i, READ_NOW - timedelta(minutes=10 * i + 3), BG) for i in range(12)]
    never = never_read(tmp_path, rows, BG, timedelta(hours=2), 25, non_interactive_backlog_days=0)
    assert not never, f"{len(never)} background sign-ins never read: {sorted(never)}"


# ======================================================================== n23: purged once judged
def test_n23_background_sign_ins_read_during_a_catch_up_go_once_they_are_judged(tmp_path):
    rows = [row(i, READ_NOW - timedelta(minutes=10 * i + 3)) for i in range(6 * 48)]   # 48 h, one every 10 minutes
    server = Server(rows, size=12)                                                       # a page: two hours
    radar = Radar(tmp_path, server, non_interactive_max_catchup_hours=6, backlog_pages_per_run=1,
                  download_seconds_per_scan=0, non_interactive_retention_hours=3)
    radar.state.set(f"checkpoint:{BG}", (READ_NOW - timedelta(hours=48)).isoformat())   # the PC was off for two days
    path = radar.pm.build_context(PLUGIN).data_dir / "signins.db"
    kept = []
    for _ in range(12):
        radar.scan()
        h = SignInHistory(path)
        try:
            assert h.waiting() == 0
            kept.append(h.conn.execute(
                "SELECT COUNT(*) FROM signins WHERE interactive=0 AND ts<? AND id NOT IN (SELECT id FROM unjudged)",
                ((datetime.now(timezone.utc) - timedelta(hours=3)).timestamp(),)).fetchone()[0])
        finally:
            h.close()
    # judged and older than the 3 hours: at most the portion the scan before read (it went before it was judged)
    assert max(kept[1:]) <= 12, f"judged background sign-ins older than 3 h kept after each scan: {kept}"


# ======================================================================== n25: reading is behind
def test_n25_application_sign_ins_owed_for_long_are_said_and_not_once_nothing_reads_them(tmp_path):
    pm = manager(tmp_path)
    ctx = pm.build_context(PLUGIN)
    start, end, noted = NOW - timedelta(days=2), NOW - timedelta(days=1), NOW - timedelta(hours=20)
    ctx.state.set("backlog:servicePrincipal", [[start.isoformat(), end.isoformat(), noted.isoformat()]])
    lines = SignInThreatsPlugin()._behind(ctx, NOW)
    assert said(lines, "sign-ins of applications"), f"application sign-ins owed for 20 hours: {lines}"
    pm.set_rule_enabled(PLUGIN, "app_signins", False)          # nothing reads them now: nothing to catch up with
    assert SignInThreatsPlugin()._behind(pm.build_context(PLUGIN), NOW) == []


# ======================================================================== n30: what is held back, then ticked off
def test_n30_a_stop_between_the_two_writes_of_a_delivered_scan_loses_no_held_sign_in(tmp_path):
    """A registration-service sign-in this scan holds back (it waits for its audit entry) lives only in the state the
    scan held back. RADAR stops after the first of the two writes of the delivered scan - the held state, the sign-ins
    ticked off - whichever comes first: the store is closed under it. The sign-in is still judged later."""
    now = noon()
    pm, ctx = plugin_setup(tmp_path, now)
    rows = home(now) + [registration("r1", now - timedelta(minutes=3), "c1")]
    writes = []

    def second_write_stops(name, real):
        def write(self, *args):
            writes.append(name)
            if len(writes) == 2:
                raise sqlite3.ProgrammingError("Cannot operate on a closed database.")
            return real(self, *args)
        return write

    with mock.patch.object(SignInHistory, "judged", second_write_stops("judged", SignInHistory.judged)), \
            mock.patch.object(StagedState, "commit", second_write_stops("commit", StagedState.commit)):
        with pytest.raises(sqlite3.ProgrammingError):
            registration_scan(ctx, RegistrationGraph(rows), now)
    assert sorted(writes) == ["commit", "judged"]
    found = []
    for k in range(1, 5):   # the scans after it (RADAR started again), past the 30-minute wait: no audit entry came
        found += registration_findings(registration_scan(context(pm), RegistrationGraph(rows),
                                                         now + timedelta(minutes=15 * k)))
    assert found, f"the held registration sign-in is never judged (written before the stop: {writes[0]})"


# ======================================================================== second look: attacker addresses and time
# An attacker address counts against a sign-in when what proved it happened before that sign-in - whatever scan judged
# which - and never against the sign-ins it was proved with.
SHARED = "203.0.113.77"
PEOPLE = ["bob", "carol", "dave"]
# three accounts, each at home for days, then all three from one address new to the tenant (the real new_shared_ip)
SHARED_ROWS = ([raw(f"{p}-home{d}", 60 * 24 * d + k, f"u-{p}", f"{p}@contoso.com", f"198.51.100.{10 + k}",
                    autonomousSystemNumber=64496, sessionId=f"{p}-old{d}")
                for k, p in enumerate(PEOPLE) for d in range(1, 9)]
               + [raw(f"{p}-shared", 20 + k, f"u-{p}", f"{p}@contoso.com", SHARED, autonomousSystemNumber=64999,
                      sessionId=f"{p}-new", location={"countryOrRegion": "NL", "city": "Amsterdam"})
                  for k, p in enumerate(PEOPLE)])


def shared_address_alert(tmp_path, monkeypatch, crash_once):
    """The new_shared_ip alert, judged in one complete scan - or by a scan another check's crash left incomplete and
    then by the next one, which judges the same sign-ins again (with the addresses the first one proved stored)."""
    crash = [crash_once]

    def other_check(rc):
        if crash[0]:
            crash[0] = False
            raise RuntimeError("example failure")
        return []

    monkeypatch.setenv("RADAR_HOME", str(tmp_path / "home"))        # (a data folder of its own)
    real = {rd.meta.id: rd.evaluate for rd in rules.RULES}
    rules_with(monkeypatch, brute_force=other_check, new_shared_ip=real["new_shared_ip"])
    pm = manager(tmp_path)
    alerts = AlertCenter(Store(":memory:"))
    incomplete = []
    for _ in range(2 if crash_once else 1):
        ctx, found = scan(pm, Graph(SHARED_ROWS))
        incomplete.append(bool(ctx.incomplete))
        alerts.ingest(PLUGIN, found, now=datetime.now(timezone.utc))     # (an incomplete scan's alerts go out too)
    (alert,) = [a for a in alerts.recent() if a.rule_id == "new_shared_ip"]
    return alert, incomplete


def test_second_look_sign_ins_judged_again_after_an_incomplete_scan_are_rated_as_in_one_complete_scan(tmp_path,
                                                                                                      monkeypatch):
    once, incomplete = shared_address_alert(tmp_path / "once", monkeypatch, crash_once=False)
    assert incomplete == [False]
    again, incomplete = shared_address_alert(tmp_path / "again", monkeypatch, crash_once=True)
    assert incomplete == [True, False]
    own = [text for _points, text in again.factors if "Known attacker address" in text]
    assert (again.score, own) == (once.score, []), (
        f"judged once: {once.score}; judged again after an incomplete scan: {again.score}, raised by its own "
        f"evidence: {own}")


# erin signs in from the attacker's address before anything is proved; then alice's session is stolen and used from
# it; carol signs in from elsewhere; then bob and dave from the attacker's address
BACKLOG = [raw("erin-1", 40, "u-erin", "erin@contoso.com", ATTACKER),
           raw("theft-1", 30, "u-alice", "alice@contoso.com", ATTACKER),
           raw("other-1", 25, "u-carol", "carol@contoso.com", "198.51.100.20"),
           raw("bob-1", 10, "u-bob", "bob@contoso.com", ATTACKER),
           raw("dave-1", 5, "u-dave", "dave@contoso.com", ATTACKER)]


def rates_the_address(rc):
    """Stands in for a check that rates each sign-in from the attacker's address (the assessment: with what counts
    against it)."""
    return [rules._scored(rc.assessor.assess(s, 30, "A sign-in from an address new to the account"),
                          key=f"rated|{s.id}", rule_id="risky_signin", title=f"Sign-in: {s.upn}", occurred_at=s.created,
                          subjects=[s.upn], evidence=rules._evidence([s]))
            for s in rc.new if s.ip == ATTACKER and s.id != "theft-1"]


def judged_in_portions(tmp_path, monkeypatch, per_scan):
    """The five sign-ins read by one scan and judged all at once (``per_scan`` 0) or in portions of ``per_scan``, the
    oldest first, each scan's alerts in an alert store: ({alert key: (check, severity, score, factors)}, scans)."""
    monkeypatch.setenv("RADAR_HOME", str(tmp_path / "home"))
    rules_with(monkeypatch, risky_signin=rates_the_address, session_theft=session_theft)
    pm = manager(tmp_path, judge_per_scan=per_scan)
    alerts = AlertCenter(Store(":memory:"))
    for scans in range(1, 20):
        ctx, found = scan(pm, Graph(BACKLOG))
        assert not ctx.incomplete, ctx.incomplete
        alerts.ingest(PLUGIN, found, now=datetime.now(timezone.utc))
        if not ctx.again:
            break
    assert waiting(ctx) == []
    return {a.key: (a.rule_id, a.severity, a.score, [text for _p, text in a.factors]) for a in alerts.recent()}, scans


def test_second_look_a_backlog_judged_all_at_once_and_in_portions_gives_the_same_alerts(tmp_path, monkeypatch):
    whole, scans = judged_in_portions(tmp_path / "whole", monkeypatch, 0)
    assert scans == 1
    parts, scans = judged_in_portions(tmp_path / "parts", monkeypatch, 1)
    assert scans == 5
    assert {k: v[:3] for k, v in whole.items()} == {k: v[:3] for k, v in parts.items()}
    # within the one scan as across the five: the address proved by alice's stolen session counts against bob's and
    # dave's sign-ins after it - not against erin's before it, not against the theft itself
    for judged in (whole, parts):
        raised = sorted(k for k, (*_x, factors) in judged.items() if any("Known attacker address" in t for t in factors))
        assert raised == ["rated|bob-1", "rated|dave-1"], raised


# ======================================================================== second look: time-outs in turn
def test_second_look_checks_out_of_time_in_turn_leave_one_scan_incomplete_not_every_one(tmp_path, monkeypatch):
    """Brute force runs out of its time in every odd scan, password spray in every even one: each check's count of
    time-outs in a row starts again with the scan it gets through. One count for the scan says how many scans in a row
    something ran out of time: from the second on, whatever does is given up - the scan is complete without it, and
    the user is told which check that is."""
    scan_no = [0]

    def check(rule_id, slow_in):
        def evaluate(rc):
            if scan_no[0] and scan_no[0] % 2 == slow_in:
                time.sleep(PAST)
                rc.history.query(limit=1)
            return [Finding(key=f"{rule_id}|{s.id}", title=f"Attack: {s.upn}", rule_id=rule_id,
                            severity=Severity.HIGH, score=80, occurred_at=s.created, subjects=[s.upn])
                    for s in rc.new if s.ip == ATTACKER]
        return evaluate

    rules_with(monkeypatch, brute_force=check("brute_force", 1), password_spray=check("password_spray", 0))
    pm = manager(tmp_path, rule_timeout_seconds=LIMIT, judge_per_scan=3)
    rows = [raw(f"old{i}", 60 - i, f"u{i}", f"user{i}@contoso.com", "198.51.100.20") for i in range(3)]
    ctx, _ = scan(pm, Graph(rows, APP_ROWS))
    assert not ctx.incomplete
    state = pm.build_context(PLUGIN).state
    marks = [(state.get("checkpoint:interactiveUser"), state.get("checkpoint:servicePrincipal"))]
    incomplete, given_up, reported = [], [], []
    for k in range(1, 6):
        scan_no[0] = k
        rows.append(raw("attack", 1, "u9", "user9@contoso.com", ATTACKER) if k == 3
                    else raw(f"new{k}", 2, "u5", "user5@contoso.com", "198.51.100.20"))
        ctx, found = scan(pm, Graph(rows, APP_ROWS))
        incomplete.append([text.split(" (")[0] for text in ctx.incomplete])
        given_up.append([text.split(" (")[0] for text in ctx.failing])
        reported += [f.key for f in found]
        state = pm.build_context(PLUGIN).state
        marks.append((state.get("checkpoint:interactiveUser"), state.get("checkpoint:servicePrincipal")))
    assert incomplete == [["the check 'Brute force'"], [], [], [], []], incomplete
    assert given_up == [[], ["the check 'Password spray'"], ["the check 'Brute force'"], ["the check 'Password spray'"],
                        ["the check 'Brute force'"]], given_up
    assert "password_spray|attack" in reported                          # judged by the check that got through
    assert waiting(ctx) == [] and len(set(marks)) > 2, marks             # ticked off; the bookmarks move


# ======================================================================== second look: what is owed
def test_second_look_owed_sign_ins_that_age_out_unread_are_said_once_and_the_reminder_comes_before(tmp_path, caplog):
    """A scan's reading is cut (non_interactive_backlog_days 0: what it leaves is owed while it lies within the
    catch-up hours, 6); the scans after it have no time left for it. What ages out unread is given up: a warning in
    the log and one sentence for the user - which, from when to when, not read and will not be. The "reading is
    behind" reminder (behind_warn_hours 6, as long as the catch-up) comes with the first of it - before all is lost."""
    newest = [row(i, READ_NOW - timedelta(minutes=i + 1)) for i in range(6)]
    unread = [row(50 + i, READ_NOW - timedelta(minutes=45 - i)) for i in range(6)]
    server = Server(newest + unread, size=2)
    radar = Radar(tmp_path, server, download_streams=1, download_seconds_per_scan=25, non_interactive_backlog_days=0)
    radar.state.set(f"checkpoint:{BG}", (READ_NOW - timedelta(minutes=30)).isoformat())
    clock = Clock()
    server.hook = per_page(clock, 10)
    radar.download(READ_NOW, clock)
    ((start, _end),) = radar.owed()
    assert start < READ_NOW - timedelta(minutes=45) and not {r["id"] for r in unread} & radar.stored()[0]
    radar.set(download_seconds_per_scan=5)          # the scans after it: the new sign-ins take all their time
    told, owed = {}, {}
    for hours in (1, 3, 5.5, 6, 6.5):
        clock = Clock()
        server.hook = per_page(clock, 10)
        caplog.clear()
        owed[hours] = radar.owed()
        with caplog.at_level(logging.WARNING):
            ctx, _fetched, _new = radar.download(READ_NOW + timedelta(hours=hours), clock)
        told[hours] = (list(ctx.behind), [r.getMessage() for r in caplog.records if "will not be" in r.getMessage()])
    assert told[1] == told[3] == ([], [])
    ((first, end),) = owed[5.5]                     # (what the scans after the first one left is owed with it)
    assert first == start
    lines, logged = told[5.5]                       # what lies further back than 6 h by now: given up, and said
    cut = READ_NOW - timedelta(minutes=30)
    lost = said(lines, "background sign-ins", timefmt.stamp(start), timefmt.stamp(cut), "not read and will not be")
    assert len(lost) == 1 and len(logged) == 1 and graph_time(start) in logged[0], (lines, logged)
    assert said(lines, "has not kept up") and said(lines, timefmt.stamp(cut), timefmt.stamp(end), "not read yet")
    assert timefmt.unzoned(" ".join(lines)) == []
    lines, logged = told[6]                         # the rest
    assert len(said(lines, timefmt.stamp(cut), timefmt.stamp(end), "will not be")) == 1 and len(logged) == 1
    assert told[6.5] == ([], []) and radar.owed() == []     # each stretch said once; nothing is owed any more


def test_second_look_a_stretch_left_by_cut_readings_is_owed_once_since_it_was_first_noted(tmp_path):
    rows = [row(i, READ_NOW - timedelta(minutes=i + 1)) for i in range(6)]
    server = Server(rows, size=2)
    radar = Radar(tmp_path, server, download_streams=1, download_seconds_per_scan=5)
    radar.state.set(f"checkpoint:{BG}", (READ_NOW - timedelta(minutes=30)).isoformat())
    for hours in range(6):                          # each scan: one page in its time, then its time is up
        clock = Clock()
        server.hook = per_page(clock, 10)
        radar.download(READ_NOW + timedelta(hours=hours), clock)
    owed = radar.state.get(f"backlog:{BG}")
    spans = sorted((parse_time(a), parse_time(b)) for a, b, _noted in owed)
    assert all(b1 < a2 for (_a1, b1), (a2, _b2) in zip(spans, spans[1:])), f"overlapping owed periods: {spans}"
    assert min(parse_time(noted) for _a, _b, noted in owed) == READ_NOW   # owed since the first scan noted it


def test_second_look_application_sign_ins_owed_name_no_time_for_reading_they_do_not_have(tmp_path):
    pm = manager(tmp_path)
    ctx = pm.build_context(PLUGIN)
    start, end, noted = NOW - timedelta(days=2), NOW - timedelta(days=1), NOW - timedelta(hours=20)
    ctx.state.set("backlog:servicePrincipal", [[start.isoformat(), end.isoformat(), noted.isoformat()]])
    text = " ".join(SignInThreatsPlugin()._behind(ctx, NOW))
    assert "sign-ins of applications" in text.lower() and "backlog_pages_per_run" in text
    assert "download_seconds_per_scan" not in text and "time for reading" not in text, text
    ctx.state.set(f"backlog:{HAND}", [[start.isoformat(), end.isoformat(), noted.isoformat()]])   # with sign-ins by hand
    text = " ".join(SignInThreatsPlugin()._behind(ctx, NOW))
    assert "download_seconds_per_scan" in text and "the sign-ins of applications are read without that limit" in text
