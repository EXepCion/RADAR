"""An account the copy of the accounts calls disabled may have been enabled since the copy was read (it is read every
``account_sync_hours``). Before a rule says "disabled", RADAR asks Entra about that account again - only about the
accounts that would otherwise be accused - and keeps what it learns in the copy."""
import dataclasses
import json
import logging
import os
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

import pytest

from conftest import T0, make_signin
from radar import account_events
from radar.config import ConfigManager
from radar.graph import GraphError
from radar.plugin_api import PluginContext, Severity
from radar.plugin_manager import PluginManager
from radar.plugins.signin_threats import SignInThreatsPlugin
from radar.plugins.signin_threats.accounts import AccountDirectory, AccountInfo
from radar.plugins.signin_threats.scoring import Assessor
from radar.store import Store

PLUGIN = "signin_threats"
UID = "7d3c1f2e-5a6b-4c8d-9e0f-1a2b3c4d5e6f"
OLD_UPN, NEW_UPN = "front.desk@contoso.com", "Shared.Desk@contoso.com"   # renamed since the copy was read
DISABLED = "Account is disabled - a successful sign-in should be impossible"


def stamp(dt):
    return dt.strftime("%Y-%m-%dT%H:%M:%S.0000000Z")


def raw(sid, when, user_id=UID, upn=OLD_UPN, code=0):
    return {"id": sid, "createdDateTime": stamp(when), "userId": user_id, "userPrincipalName": upn,
            "ipAddress": "198.51.100.20", "autonomousSystemNumber": 64500, "status": {"errorCode": code},
            "isInteractive": True, "appDisplayName": "Office 365", "clientAppUsed": "Browser",
            "location": {"countryOrRegion": "CA", "city": "Toronto"}}


def desk(user_id=UID, upn=OLD_UPN, enabled=False):
    return AccountInfo(user_id=user_id, upn=upn, display_name="Front Desk", enabled=enabled)


def event(title, when, user_id=UID):
    return {"id": f"{title}|{when.isoformat()}", "ts": when.isoformat(), "kind": "account", "title": title,
            "who": "Front Desk", "upn": OLD_UPN, "user_id": user_id, "by": "helpdesk@contoso.com", "detail": "",
            "failed": False}


class Graph:
    """Entra as a scan sees it: these sign-ins, nothing in the audit log, and one answer for every account read again
    (``enabled``), or no answer at all (``fail``: throttled - every request; ``missing``: these accounts are gone)."""

    def __init__(self, rows, enabled=True, fail=False, missing=()):
        self.rows, self.enabled, self.fail, self.missing, self.users = rows, enabled, fail, set(missing), []

    def get_pages(self, path, params=None, max_pages=None):
        flt = (params or {}).get("$filter", "")
        # (the new sign-ins only: a later scan also asks for older ones - "createdDateTime le" - to extend the baseline)
        if path.endswith("auditLogs/signIns") and "'interactiveUser'" in flt and "createdDateTime le" not in flt:
            yield list(self.rows)

    def get(self, path, params=None):
        if path.startswith("/v1.0/users/"):
            uid = path.rsplit("/", 1)[-1]
            self.users.append(uid)
            assert "accountEnabled" in params["$select"]
            if self.fail:
                raise GraphError(429, "TooManyRequests", "slow down")
            if uid in self.missing:
                raise GraphError(404, "Request_ResourceNotFound", f"Resource '{uid}' does not exist")
            return {"id": uid, "accountEnabled": self.enabled, "userPrincipalName": NEW_UPN, "displayName": "Shared Desk"}
        raise GraphError(404, "Request_ResourceNotFound", "not part of this test")


def write_events(ctx, events):
    """What the audit watch keeps of account events (directory_audit, next to this plugin's folder)."""
    folder = ctx.data_dir.parent / account_events.PLUGIN
    folder.mkdir(parents=True, exist_ok=True)
    (folder / account_events.FILE).write_text(json.dumps(list(events)), encoding="utf-8")


def own_home(tmp_path):
    """This test's data folder: under its own tmp_path. RADAR's default folder (paths.*, without RADAR_HOME) is the data
    of the RADAR installed on this PC - so the test refuses to go on unless the environment points into its tmp_path
    too (conftest sets that; a file run from anywhere else does not get past here)."""
    env = os.environ.get("RADAR_HOME") or ""
    if not env or not Path(env).resolve().is_relative_to(Path(tmp_path).resolve()):
        raise RuntimeError(f"RADAR_HOME={env!r} is not inside this test's tmp_path: refusing to touch RADAR's data")
    return Path(tmp_path) / "home"


def context(pm):
    """A scan's context, its folder taken from the test's tmp_path (``pm.home``) - never from the environment."""
    own_home(pm.tmp_path)
    ctx = dataclasses.replace(pm.build_context(PLUGIN), data_dir=pm.home / "plugin-data" / PLUGIN)
    ctx.data_dir.mkdir(parents=True, exist_ok=True)
    return ctx


#: background sign-ins kept as long as the rest (retention_days) - kept for 3 h, a re-run of the rules judges nothing
#: again (test_rerun_background)
KEPT_AS_LONG = {"non_interactive_retention_hours": 30 * 24}


def kept_as_long(data_dir, at):
    """The sign-in history as this version leaves it once it has kept background sign-ins as long as the rest
    (KEPT_AS_LONG) for 30 days by ``at``: its line of background sign-ins at its own limit (background_from, kept_from)
    - a re-run of the rules judges again (test_rerun_background). (A scan's purge keeps the moment it first purges as
    the line: the history it leaves holds them all only 30 days later.)"""
    from radar.plugins.signin_threats.history import BACKGROUND_FROM, KEPT_FROM, SignInHistory

    history = SignInHistory(Path(data_dir) / "signins.db")
    try:
        line = repr((at - timedelta(days=30)).timestamp())
        history.conn.executemany("INSERT OR REPLACE INTO meta(key, value) VALUES(?, ?)",
                                 [(BACKGROUND_FROM, line), (KEPT_FROM, line)])
        history.conn.commit()
    finally:
        history.close()


def setup(tmp_path, accounts, synced_at, events=(), settings=None):
    home = own_home(tmp_path)
    cfg = ConfigManager(tmp_path / "config.json")
    for name, value in (settings or {}).items():
        cfg.set("plugins", PLUGIN, "settings", name, value=value)
    pm = PluginManager(cfg, Store(":memory:"), graph_factory=lambda: None,
                       user_dir=tmp_path / "none", stop_event=threading.Event())
    pm.tmp_path, pm.home = tmp_path, home
    pm.discover()
    ctx = context(pm)
    AccountDirectory({a.user_id: a for a in accounts}, synced_at).save(ctx.data_dir / "accounts.json")
    if events:
        write_events(ctx, events)
    return pm, ctx


def scan(ctx, graph, at=None):
    """One scan; ``at``: the scan ran at that moment (when Entra was asked, for one)."""
    ctx.graph = graph
    if at is None:
        return SignInThreatsPlugin().run(ctx)
    with mock.patch.object(PluginContext, "now", lambda self: at):   # (the scan works with a copy of the context)
        return SignInThreatsPlugin().run(ctx)


def state_alerts(findings):
    return [f for f in findings if f.rule_id == "account_state"]


def ids(f):
    return {r.get("Sign-in ID") for r in f.evidence}


def copy_of(ctx, user_id=UID):
    return AccountDirectory.load(ctx.data_dir / "accounts.json").get(user_id)


def says_disabled(findings):
    return [t for f in findings for _p, t in f.factors if "Account is disabled" in str(t)]


# ---------------------------------------------------------------------------------------------- the case
def test_an_account_enabled_again_signs_in_without_an_alert_and_what_came_before_still_counts(tmp_path):
    """The copy (read at 07:55) says disabled; the account was enabled at 09:33 and the person signs in from 10:12.
    Entra says it is enabled: the sign-ins after 09:33 are no "disabled account" - one before it still is."""
    now = datetime.now(timezone.utc)
    synced, enabled = now - timedelta(hours=3), now - timedelta(hours=2)
    pm, ctx = setup(tmp_path, [desk()], synced, [event("Account enabled", enabled)], settings=KEPT_AS_LONG)
    graph = Graph([raw("before", now - timedelta(hours=2, minutes=30)),
                   raw("after1", now - timedelta(hours=1)), raw("after2", now - timedelta(minutes=30))])
    findings = scan(ctx, graph)
    assert graph.users == [UID]                                   # asked once, about this account only
    alerts = state_alerts(findings)
    assert len(alerts) == 1 and alerts[0].title.startswith("Disabled account signed in")
    assert ids(alerts[0]) == {"before"}                           # while it was still disabled
    assert any(DISABLED in t for _p, t in alerts[0].factors) and alerts[0].severity == Severity.HIGH
    assert "enabled again " in alerts[0].fields["Account context"]   # (not a bare "enabled" under "Disabled account")
    copy = copy_of(ctx)                                           # later scans, the windows and the map see it too
    assert copy.enabled and copy.upn == NEW_UPN.lower() and copy.display_name == "Shared Desk"
    assert copy.enabled_again == enabled and copy.at_sync is False and copy.checked[1] is True
    # judged again from the stored history (no Graph), where it holds every background sign-in: the same
    kept_as_long(ctx.data_dir, now)
    again = SignInThreatsPlugin().reevaluate(context(pm), 24)
    assert [ids(f) for f in state_alerts(again)] == [{"before"}]
    # the next scan asks nothing: the copy says enabled
    later = Graph([raw("after3", now - timedelta(minutes=5))])
    assert state_alerts(scan(context(pm), later)) == [] and later.users == []


def test_sign_ins_after_the_account_was_enabled_carry_no_disabled_reason(tmp_path):
    """Enabled at 09:33, the password reset at 10:08, the person signs in from 10:12: nothing is said - and nothing has
    to be asked, the audit log already says the account is enabled."""
    now = datetime.now(timezone.utc)
    reset = {**event("Password reset by an admin", now - timedelta(minutes=95)), "kind": "password"}
    pm, ctx = setup(tmp_path, [desk()], now - timedelta(hours=3), [event("Account enabled", now - timedelta(hours=2)), reset])
    graph = Graph([raw(f"s{i}", now - timedelta(minutes=20 * i)) for i in range(1, 5)])
    findings = scan(ctx, graph)
    assert state_alerts(findings) == [] and says_disabled(findings) == [] and graph.users == []


def test_an_account_that_is_still_disabled_is_reported_as_before(tmp_path):
    now = datetime.now(timezone.utc)
    pm, ctx = setup(tmp_path, [desk()], now - timedelta(hours=3))
    graph = Graph([raw("s1", now - timedelta(hours=1))], enabled=False)
    alerts = state_alerts(scan(ctx, graph))
    assert graph.users == [UID]
    assert len(alerts) == 1 and alerts[0].severity == Severity.HIGH and any(DISABLED in t for _p, t in alerts[0].factors)
    copy = copy_of(ctx)
    assert not copy.enabled and copy.enabled_again is None and copy.upn == NEW_UPN.lower()   # (renamed all the same)
    assert copy.checked[1] is False


def test_enabled_without_an_event_on_file_accuses_nothing_and_forgets_nothing(tmp_path):
    """The audit watch may be switched off, or its "Account enabled" is not in yet: Entra's word alone. Nothing says
    since when - so nothing is accused; that the copy said disabled is kept (the event may still come)."""
    now = datetime.now(timezone.utc)
    pm, ctx = setup(tmp_path, [desk()], now - timedelta(hours=3))
    findings = scan(ctx, Graph([raw("s1", now - timedelta(hours=2, minutes=50)), raw("s2", now - timedelta(hours=1))]))
    assert state_alerts(findings) == [] and says_disabled(findings) == []
    copy = copy_of(ctx)
    assert copy.enabled and copy.enabled_again is None and copy.upn == NEW_UPN.lower()
    assert copy.at_sync is False and copy.state_at(now - timedelta(hours=1)) is None


# ---------------------------------------------------------------------------------------------- what came after
@pytest.mark.parametrize("entra_now", ["disabled", "enabled"])
def test_an_account_found_enabled_and_then_disabled_again_is_flagged_again(tmp_path, entra_now):
    """The copy (read at -4 h) says disabled; the account was enabled at -3 h and an earlier scan found it enabled. A
    responder disables it again at -40 min and a token signs in 20 minutes later: a disabled account's sign-in - once
    Entra confirms that the account still is disabled. (Enabled once more by now, the event not on file yet: nobody
    knows when, so nothing is said.) A sign-in 2 minutes after the disable is a race, not an alert."""
    now = datetime.now(timezone.utc)
    synced, enabled, disabled = now - timedelta(hours=4), now - timedelta(hours=3), now - timedelta(minutes=40)
    pm, ctx = setup(tmp_path, [desk()], synced, [event("Account enabled", enabled)])
    first = Graph([raw("before", enabled - timedelta(minutes=30)), raw("back", now - timedelta(hours=2))])
    assert [ids(f) for f in state_alerts(scan(ctx, first, at=now - timedelta(minutes=90)))] == [{"before"}]
    assert copy_of(ctx).enabled and first.users == [UID]
    write_events(ctx, [event("Account enabled", enabled), event("Account disabled", disabled)])
    graph = Graph([raw("race", disabled + timedelta(minutes=2)), raw("token", disabled + timedelta(minutes=20))],
                  enabled=entra_now == "enabled")
    alerts = state_alerts(scan(context(pm), graph))
    assert graph.users == [UID]                                     # asked before it is said
    if entra_now == "disabled":
        # (the day's alert from the whole day: the first scan's "before" with it when it was the same day)
        day = [t.astimezone().strftime("%Y-%m-%d") for t in (enabled - timedelta(minutes=30), disabled + timedelta(minutes=20))]
        assert [ids(f) for f in alerts] == [{"token"} | ({"before"} if day[0] == day[1] else set())]
        assert alerts[0].severity == Severity.HIGH
        assert "DISABLED" in alerts[0].fields["Account context"] and not copy_of(ctx).enabled
    else:
        assert alerts == [] and copy_of(ctx).enabled


@pytest.mark.parametrize("entra_now", ["disabled", "enabled"])
def test_an_account_disabled_after_the_copy_was_read(tmp_path, entra_now):
    """The copy says enabled; the audit watch logged "Account disabled" at -60 min since. A successful sign-in after that
    is a disabled account's - once Entra confirms it still is; one within minutes of it is a race (the two logs do not
    agree to the minute). Entra says enabled now: enabled again at a moment not on file yet - nothing is said."""
    now = datetime.now(timezone.utc)
    disabled = now - timedelta(minutes=60)
    pm, ctx = setup(tmp_path, [desk(enabled=True)], now - timedelta(hours=3), [event("Account disabled", disabled)])
    graph = Graph([raw("before", disabled - timedelta(minutes=30)), raw("race", disabled + timedelta(minutes=3)),
                   raw("after", disabled + timedelta(minutes=30))], enabled=entra_now == "enabled")
    alerts = state_alerts(scan(ctx, graph))
    assert graph.users == [UID]
    if entra_now == "disabled":
        assert [ids(f) for f in alerts] == [{"after"}] and alerts[0].severity == Severity.HIGH
        assert not copy_of(ctx).enabled
    else:
        assert alerts == [] and copy_of(ctx).enabled


def test_an_enable_the_audit_watch_has_not_seen_yet_is_waited_for_not_forgotten(tmp_path):
    """Entra says enabled, but the audit watch has not logged "Account enabled" yet (the audit log comes minutes to an
    hour late): since when is not known - nothing is said yet, and nothing is forgotten. The next scan finds the event
    and says what signed in while the account was still disabled - without asking Entra again; so does a re-run of
    the rules over the stored history. Said once: the scan after that does not say it again."""
    now = datetime.now(timezone.utc)
    enabled = now - timedelta(hours=2)
    pm, ctx = setup(tmp_path, [desk()], now - timedelta(hours=3), settings=KEPT_AS_LONG)
    graph = Graph([raw("while", now - timedelta(hours=2, minutes=30)), raw("after", now - timedelta(hours=1))])
    assert state_alerts(scan(ctx, graph)) == [] and graph.users == [UID] and copy_of(ctx).enabled
    write_events(ctx, [event("Account enabled", enabled)])
    later = Graph([raw("later", now - timedelta(minutes=5))])
    alerts = state_alerts(scan(context(pm), later))
    assert [ids(f) for f in alerts] == [{"while"}] and later.users == []
    assert alerts[0].severity == Severity.HIGH and any(DISABLED in t for _p, t in alerts[0].factors)
    assert "enabled again " in alerts[0].fields["Account context"]
    kept_as_long(ctx.data_dir, now)   # (where the history holds every background sign-in)
    again = SignInThreatsPlugin().reevaluate(context(pm), 24)
    assert [ids(f) for f in state_alerts(again)] == [{"while"}]
    assert state_alerts(scan(context(pm), Graph([]))) == []


def test_a_re_enable_not_on_file_yet_leaves_the_time_since_the_last_disable_open(tmp_path):
    """On file: enabled at -2 h, disabled at -90 min. Entra says enabled now: enabled once more, and the audit log does
    not say when yet. A sign-in at -60 min may have been before or after that - nothing is said; when the event comes
    (-30 min), it was a disabled account's. (Entra not reachable: the same events say disabled at -60 min - see below:
    one way of working it out, with or without Entra's answer.)"""
    now = datetime.now(timezone.utc)
    on_file = [event("Account enabled", now - timedelta(hours=2)), event("Account disabled", now - timedelta(minutes=90))]
    pm, ctx = setup(tmp_path, [desk()], now - timedelta(hours=3), on_file)
    graph = Graph([raw("s1", now - timedelta(minutes=60))])
    assert state_alerts(scan(ctx, graph)) == [] and graph.users == [UID]
    write_events(ctx, on_file + [event("Account enabled", now - timedelta(minutes=30))])
    later = Graph([])
    assert [ids(f) for f in state_alerts(scan(context(pm), later))] == [{"s1"}] and later.users == []


# ---------------------------------------------------------------------------------------------- Graph cannot be asked
def test_when_entra_cannot_be_asked_the_account_events_decide(tmp_path, caplog):
    now = datetime.now(timezone.utc)
    enabled = now - timedelta(hours=2)
    pm, ctx = setup(tmp_path, [desk()], now - timedelta(hours=3), [event("Account enabled", enabled)])
    graph = Graph([raw("before", now - timedelta(hours=2, minutes=30)), raw("after", now - timedelta(hours=1))], fail=True)
    with caplog.at_level(logging.WARNING):
        findings = scan(ctx, graph)
    assert graph.users == [UID] and not ctx.incomplete              # (a warning, never a failed scan)
    assert [ids(f) for f in state_alerts(findings)] == [{"before"}]
    assert OLD_UPN in caplog.text
    copy = copy_of(ctx)
    assert copy.enabled and copy.enabled_again == enabled and copy.upn == OLD_UPN   # (no new name learned)
    assert copy.checked is None


def test_when_entra_does_not_answer_it_is_not_asked_again_in_the_same_scan(tmp_path):
    """Every request waits through its retries (Retry-After up to two minutes, five times): when Entra does not answer
    one, the other accounts of the scan are judged by the copy and the audit watch's events, not asked one by one."""
    now = datetime.now(timezone.utc)
    users = [f"0000000{i}-1111-4222-8333-444444444444" for i in range(1, 4)]
    pm, ctx = setup(tmp_path, [desk(u, f"desk{i}@contoso.com") for i, u in enumerate(users)], now - timedelta(hours=3),
                    [event("Account enabled", now - timedelta(hours=2), users[2])])
    graph = Graph([raw(f"s{i}", now - timedelta(minutes=60 - i), u, f"desk{i}@contoso.com") for i, u in enumerate(users)],
                  fail=True)
    alerts = state_alerts(scan(ctx, graph))
    assert len(graph.users) == 1 and not ctx.incomplete
    assert sorted(ids(f).pop() for f in alerts) == ["s0", "s1"]    # (the third was enabled by the audit log's word)


def test_an_account_that_is_gone_does_not_stop_the_others_from_being_asked(tmp_path):
    now = datetime.now(timezone.utc)
    users = [f"0000000{i}-1111-4222-8333-444444444444" for i in range(1, 4)]
    pm, ctx = setup(tmp_path, [desk(u, f"desk{i}@contoso.com") for i, u in enumerate(users)], now - timedelta(hours=3))
    graph = Graph([raw(f"s{i}", now - timedelta(minutes=60 - i), u, f"desk{i}@contoso.com") for i, u in enumerate(users)],
                  enabled=False, missing={users[0]})
    alerts = state_alerts(scan(ctx, graph))
    assert graph.users == users and len(alerts) == 3


@pytest.mark.parametrize("disabled_again", [False, True])
def test_when_entra_cannot_be_asked_and_no_event_says_otherwise_the_copy_stands(tmp_path, disabled_again):
    """No event on file - or the account was enabled and disabled again since the copy was read: as before."""
    now = datetime.now(timezone.utc)
    events = ([event("Account enabled", now - timedelta(hours=2)), event("Account disabled", now - timedelta(minutes=90))]
              if disabled_again else [])
    pm, ctx = setup(tmp_path, [desk()], now - timedelta(hours=3), events)
    alerts = state_alerts(scan(ctx, Graph([raw("s1", now - timedelta(hours=1))], fail=True)))
    assert len(alerts) == 1 and alerts[0].severity == Severity.HIGH
    assert not copy_of(ctx).enabled


# ---------------------------------------------------------------------------------------------- what is asked
def test_only_the_accounts_that_would_be_accused_are_read_again(tmp_path):
    now = datetime.now(timezone.utc)
    synced = now - timedelta(hours=3)
    accused, refused, quiet, early, fine = (f"0000000{i}-1111-4222-8333-444444444444" for i in range(1, 6))
    pm, ctx = setup(tmp_path, [desk(accused, "accused@contoso.com"), desk(refused, "refused@contoso.com"),
                               desk(quiet, "quiet@contoso.com"), desk(early, "early@contoso.com"),
                               desk(fine, "fine@contoso.com", enabled=True)], synced)
    graph = Graph([raw("a", now - timedelta(hours=1), accused, "accused@contoso.com"),
                   raw("r", now - timedelta(hours=1), refused, "refused@contoso.com", code=50057),
                   raw("e", synced - timedelta(minutes=30), early, "early@contoso.com"),   # before the copy was read
                   raw("f", now - timedelta(hours=1), fine, "fine@contoso.com")], enabled=False)
    scan(ctx, graph)
    assert graph.users == [accused]


def test_at_most_twenty_accounts_are_read_again_in_one_scan(tmp_path):
    now = datetime.now(timezone.utc)
    users = [f"{i:08d}-1111-4222-8333-444444444444" for i in range(25)]
    pm, ctx = setup(tmp_path, [desk(u, f"desk{i}@contoso.com") for i, u in enumerate(users)], now - timedelta(hours=3))
    graph = Graph([raw(f"s{i}", now - timedelta(minutes=100 - i), u, f"desk{i}@contoso.com") for i, u in enumerate(users)])
    alerts = state_alerts(scan(ctx, graph))
    assert len(graph.users) == 20 and len(set(graph.users)) == 20
    assert len(alerts) == 5                                         # the rest: judged by the copy, as before
    directory = AccountDirectory.load(ctx.data_dir / "accounts.json")
    assert sum(1 for u in users if directory.get(u).enabled) == 20


# ---------------------------------------------------------------------------------------------- the one decision
def test_disabled_at_a_moment_is_decided_in_one_place():
    synced, enabled = T0, T0 + timedelta(hours=2)
    off = AccountDirectory({"u1": AccountInfo(user_id="u1", upn="a@contoso.com", enabled=False)}, synced)
    again = AccountDirectory({"u1": AccountInfo(user_id="u1", upn="a@contoso.com", at_sync=False,
                                                changes=((enabled, True),))}, synced)
    on = AccountDirectory({"u1": AccountInfo(user_id="u1", upn="a@contoso.com")}, synced)
    never = AccountDirectory({"u1": AccountInfo(user_id="u1", upn="a@contoso.com", enabled=False)})   # no copy read yet
    at = lambda d, minutes: d.disabled_at(d.get("u1"), T0 + timedelta(minutes=minutes))  # noqa: E731
    assert (at(off, -10), at(off, 10), at(off, 600)) == (False, True, True)      # before the copy was read: unknown
    assert (at(again, -10), at(again, 10), at(again, 105), at(again, 121)) == (False, True, True, False)
    # a sign-in logged a few minutes before the audit log's moment of enabling: the two logs do not agree to the minute
    assert at(again, 115) is False
    assert (at(on, 10), at(never, 10), off.disabled_at(None, T0 + timedelta(minutes=10))) == (False, False, False)
    # the account's own reasons follow the same moments
    acct = again.get("u1")
    assert any(f.text == DISABLED for f in Assessor.account_factors(acct, make_signin(30, user_id="u1")))
    assert not any("disabled" in f.text for f in Assessor.account_factors(acct, make_signin(180, user_id="u1")))


def test_the_state_at_a_moment_is_one_walk_from_the_copy_through_the_events_to_what_entra_said():
    def walk(**kw):
        return AccountInfo(user_id="u1", upn="a@contoso.com", **kw).state_at

    def m(minutes):
        return T0 + timedelta(minutes=minutes)

    # disabled when the copy was read, enabled at +60, disabled again at +120 - and Entra says so at +180
    at = walk(enabled=False, changes=((m(60), True), (m(120), False)), checked=(m(180), False))
    assert [at(m(x)) for x in (30, 55, 90, 125, 135, 200)] == [False, True, True, True, False, False]
    # (55: logged 5 minutes before the enable - after it; 125: 5 minutes after the disable - a race)
    # Entra says enabled at +180, no "Account enabled" after +120 on file (yet): +120 to +180 is not known
    at = walk(enabled=True, at_sync=False, changes=((m(60), True), (m(120), False)), checked=(m(180), True))
    assert [at(m(x)) for x in (30, 90, 150, 200)] == [False, True, None, True]
    # Entra says enabled and nothing is on file: since the copy was read, not known
    at = walk(enabled=True, at_sync=False, checked=(m(180), True))
    assert [at(m(x)) for x in (30, 200)] == [None, True]
    # "disabled" with nothing between it and a copy that said disabled: an enable is missing before it
    at = walk(enabled=False, changes=((m(120), False),))
    assert [at(m(x)) for x in (60, 150)] == [None, False]
    # enabled when the copy was read, disabled at +60: disabled from then on (after the race)
    at = walk(enabled=True, changes=((m(60), False),))
    assert [at(m(x)) for x in (30, 65, 90)] == [True, True, False]


# what RADAR 1.0.13 builds an account from - exactly these fields, it fails on any other
OLD_FIELDS = {"user_id", "upn", "display_name", "enabled", "user_type", "created", "pwd_changed", "last_signin",
              "synced_onprem", "roles", "pim_roles", "mfa_excluded", "phishing_resistant", "breakglass", "mfa_registered",
              "mfa_methods", "licenses"}


def test_the_helpers_refuse_a_data_folder_outside_the_tests_own(tmp_path, monkeypatch):
    """A test file run without conftest (no RADAR_HOME) would otherwise scan and write the data of the RADAR installed
    on this PC: the helpers stop before anything is touched."""
    monkeypatch.delenv("RADAR_HOME", raising=False)
    with pytest.raises(RuntimeError, match="refusing"):
        setup(tmp_path, [desk()], T0)
    monkeypatch.setenv("RADAR_HOME", str(tmp_path.parent / "elsewhere"))
    with pytest.raises(RuntimeError, match="refusing"):
        own_home(tmp_path)


def test_what_is_learned_is_kept_where_an_older_radar_does_not_trip_over_it(tmp_path):
    """An older RADAR builds each account from exactly the fields it knows: what is learned after the copy was read is
    kept beside the accounts, not in them (installing an older version must not break the scan). What the audit watch
    saw is read from its own file every time, never kept here."""
    path = tmp_path / "accounts.json"
    checked = T0 + timedelta(hours=3)
    AccountDirectory({UID: AccountInfo(user_id=UID, upn=OLD_UPN, at_sync=False, checked=(checked, True),
                                       changes=((T0 + timedelta(hours=1), True),)),
                      "u2": AccountInfo(user_id="u2", upn="b@contoso.com")}, T0).save(path)
    data = json.loads(path.read_text(encoding="utf-8"))
    assert all(set(row) == OLD_FIELDS for row in data["accounts"].values())
    loaded = AccountDirectory.load(path)
    acct = loaded.get(UID)
    assert acct.enabled and acct.at_sync is False and acct.checked == (checked, True) and acct.changes == ()
    assert loaded.get("u2").at_sync is None and loaded.get("u2").checked is None
