"""A scan never sits silent for hours again. (A check that crashes was handled from
the start; this is about one that is slow, as after days off with very many new sign-ins.)

- each check of the sign-in scan has a time limit: one that runs out of it is stopped where it next asks the history,
  the scan goes on with the next check, and the user is told which check and why - the sign-ins are judged again once,
  then without it;
- a backlog is judged in portions, the oldest first, one scan right after the other;
- a scan that still runs far too long - a loop in Python, a download that hangs, anything in any plugin - is said once,
  with where it is."""
import logging
import re
import threading
import time
import types
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest

from conftest import T0, make_signin
from radar import stacks, timefmt
from radar.config import CORE_DEFAULTS, ConfigManager
from radar.plugin_api import Finding, Severity
from radar.plugin_manager import PluginManager
from radar.plugins.signin_threats import SignInThreatsPlugin, proofkeys, rules
from radar.plugins.signin_threats import plugin as plugin_mod
from radar.plugins.signin_threats.history import SignInHistory, TimeLimit
from radar.plugins.signin_threats.rules import RuleContext
from radar.scheduler import Scheduler
from radar.store import Store

PLUGIN = "signin_threats"
NOW = datetime.now(timezone.utc)
LIMIT = 0.3           # seconds a check has in these tests
PAST = LIMIT + 0.15   # ... and how long a slow one takes before it asks the history again
FOREVER = "WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM c) SELECT max(x) FROM c"
EVERY_ROW = "WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM c) SELECT x FROM c"


# ------------------------------------------------------------------------------------------------ helpers
def raw(i, minutes_ago):
    when = (NOW - timedelta(minutes=minutes_ago)).strftime("%Y-%m-%dT%H:%M:%S.1234567Z")
    return {"id": f"id{i}", "createdDateTime": when, "userId": f"u{i % 7}",
            "userPrincipalName": f"user{i % 7}@contoso.com", "ipAddress": "198.51.100.20",
            "status": {"errorCode": 0}, "location": {"countryOrRegion": "CA", "city": "Toronto"},
            "clientAppUsed": "Browser", "isInteractive": True, "appDisplayName": "Office 365"}


SIGNINS = [raw(i, 10 + i) for i in range(3)]


class Graph:
    """Microsoft's sign-in log with these sign-ins by hand on one page - and nothing else."""

    def __init__(self, rows=()):
        self.rows = list(rows)

    def get_pages(self, path, params=None, max_pages=None):
        if "auditLogs/signIns" in path and "'interactiveUser'" in (params or {}).get("$filter", "") and self.rows:
            yield self.rows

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


def scan(pm, graph=None):
    ctx = pm.build_context(PLUGIN)
    ctx.graph = graph or Graph()
    return ctx, SignInThreatsPlugin().run(ctx)


def state(pm):
    return pm.build_context(PLUGIN).state


def waiting(ctx):
    h = SignInHistory(ctx.data_dir / "signins.db")
    try:
        return h.pending()[0]
    finally:
        h.close()


def rules_with(monkeypatch, **evaluate):
    """The scan's checks: only these, each by the id of a real one (its name, its switch)."""
    monkeypatch.setattr(plugin_mod, "RULES", [rules.RuleDef(rd.meta, evaluate[rd.meta.id]) for rd in rules.RULES
                                              if rd.meta.id in evaluate])


def finding(rule_id):
    return Finding(key=f"{rule_id}|1", title=f"Example finding of {rule_id}", severity=Severity.LOW, rule_id=rule_id,
                   occurred_at=NOW)


def quick(rc):
    return [finding("password_spray")]


def quick_too(rc):
    return [finding("brute_force")]


def slow(rc):
    """Runs past its time, then asks the history something."""
    time.sleep(PAST)
    rc.history.query(limit=1)
    return [finding("brute_force")]


def slow_and_deaf(rc):
    """... and catches what stops it there, and reports what it has."""
    time.sleep(PAST)
    try:
        rc.history.query(limit=1)
    except Exception:  # noqa: BLE001 - (as rules do)
        pass
    return [finding("brute_force")]


def broken(rc):
    raise RuntimeError("example failure")


def keys(findings):
    return sorted(f.key for f in findings)


# ======================================================================== 1. the history keeps to a time limit
def stopped_after(h, limit, sql=FOREVER, rows=False):
    """Run a statement that never ends by itself under a time limit; the seconds until it was stopped. (A broken limit
    must not hang the tests: SQLite is told to stop from outside after a few seconds - which is no TimeLimit.)"""
    guard = threading.Timer(5, h.conn.interrupt)
    guard.start()
    started = time.monotonic()
    try:
        with pytest.raises(TimeLimit) as stopped, h.time_limit(limit):
            cursor = h.conn.execute(sql)
            if rows:
                for _row in cursor:
                    pass
            else:
                cursor.fetchone()
    finally:
        guard.cancel()
    assert stopped.value.seconds == limit
    return time.monotonic() - started


def test_once_the_time_is_up_the_history_takes_no_more_statements(history):
    history.add([make_signin(0, id="A")], unjudged=True)
    with history.time_limit(0.2):
        assert history.count() == 1 and not history.timed_out
        time.sleep(0.25)
        for ask in (history.count, lambda: history.pending(), lambda: history.query(T0, T0),
                    lambda: history.conn.execute("SELECT 1"),
                    lambda: history.conn.executemany("INSERT INTO forgotten(id, ts) VALUES(?, ?)", [("x", 1.0)]),
                    lambda: history.conn.executescript("SELECT 1;")):
            with pytest.raises(TimeLimit):
                ask()
        assert history.timed_out
    assert history.count() == 1 and history.timed_out   # the block is left: no limit (and it says how the last went)
    with history.time_limit(0.2):
        assert history.count() == 1
    assert not history.timed_out


def test_a_statement_that_would_never_end_is_stopped_at_the_limit(history):
    assert stopped_after(history, 0.3) < 1.3
    assert history.timed_out
    assert stopped_after(history, 0.3, EVERY_ROW, rows=True) < 1.3   # (also while its rows are read one by one)


def test_leaving_the_block_takes_the_limit_away_whatever_stopped_it(history):
    with pytest.raises(TimeLimit), history.time_limit(0.1):
        time.sleep(0.15)
        history.count()
    # a statement long enough to be looked at by the progress handler runs to its end
    assert history.conn.execute("WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM c LIMIT 200000) "
                                "SELECT max(x) FROM c").fetchone() == (200000,)


def test_no_limit_is_no_limit(history):
    for none in (0, None):
        with history.time_limit(none):
            time.sleep(0.05)
            assert history.count() == 0
            history.check_time()
        assert not history.timed_out


def test_a_window_reading_the_history_is_held_to_a_limit_too(tmp_path):
    path = tmp_path / "signins.db"
    SignInHistory(path).close()
    reader = SignInHistory(path, read_only=True)
    try:
        assert stopped_after(reader, 0.3) < 1.3
        assert reader.count() == 0
    finally:
        reader.close()


def test_a_long_loop_in_python_can_ask_whether_its_time_is_up(history):
    rc = RuleContext.build([], history, {}, T0, excluded={"not-the-persons"})   # (the history without some sign-ins)
    assert type(rc.history) is not SignInHistory
    with history.time_limit(0.1):
        rc.check_time()
        time.sleep(0.15)
        with pytest.raises(TimeLimit) as stopped:
            rc.check_time()
        assert rc.history.timed_out
    assert stopped.value.seconds == 0.1 and history.timed_out
    rc.check_time()                                              # the block is left: no limit


def test_what_was_read_half_way_is_read_again_by_the_next_check(history):
    rc = RuleContext.build([], history, {}, T0)
    rc._hostile, rc._activity["u1"], rc._sessions["S1"] = {}, [], ()   # (as a check stopped half-way may leave them)
    before = rc.machines
    rc.forget_reads()
    assert rc._hostile is None and rc._activity == {} and rc._sessions == {} and rc.machines is not before


# ======================================================================== 2. each check of a scan has its time
def test_a_check_that_runs_out_of_time_is_stopped_and_the_next_one_still_runs(tmp_path, monkeypatch, caplog):
    rules_with(monkeypatch, brute_force=slow, password_spray=quick)
    pm = manager(tmp_path, rule_timeout_seconds=LIMIT)
    caplog.set_level(logging.DEBUG)
    ctx, findings = scan(pm, Graph(SIGNINS))
    assert keys(findings) == ["password_spray|1"]                    # the slow one's is not there, the next one's is
    (said,) = ctx.incomplete
    assert said.startswith(f"the check 'Brute force' (did not finish within {LIMIT:g} s on 3 sign-ins; it was at slow, "
                           "test_scan_time_limits.py:"), said
    assert not ctx.failing and state(pm).get("rule_timeouts") == {"brute_force": 1}
    assert ctx.state.get("checkpoint:interactiveUser") is None and len(waiting(ctx)) == 3   # nothing ticked off
    warned = [r.getMessage() for r in caplog.records if r.levelno == logging.WARNING]
    warned = [text for text in warned if "brute_force" in text]
    assert warned and "3 sign-ins" in warned[0] and "slow, test_scan_time_limits.py:" in warned[0]
    timing = [r for r in caplog.records if r.getMessage().startswith("The checks took")]
    assert len(timing) == 1 and re.search(r"for 3 sign-ins; the slowest: brute_force 0\.\d s, password_spray 0\.\d s$",
                                          timing[0].getMessage()), timing[0].getMessage()


def test_a_check_that_catches_what_stopped_it_still_ran_out_of_time(tmp_path, monkeypatch):
    rules_with(monkeypatch, brute_force=slow_and_deaf, password_spray=quick)
    pm = manager(tmp_path, rule_timeout_seconds=LIMIT)
    ctx, findings = scan(pm, Graph(SIGNINS))
    assert keys(findings) == ["password_spray|1"]                    # what it reported is half of what it would have
    (said,) = ctx.incomplete
    assert said == f"the check 'Brute force' (did not finish within {LIMIT:g} s on 3 sign-ins)"   # (where: not known)
    assert state(pm).get("rule_timeouts") == {"brute_force": 1} and not state(pm).get("rule_failures")


def test_the_second_time_in_a_row_the_scan_is_complete_without_it_and_it_is_tried_again(tmp_path, monkeypatch):
    rules_with(monkeypatch, brute_force=slow, password_spray=quick)
    pm = manager(tmp_path, rule_timeout_seconds=LIMIT)
    ctx, _ = scan(pm, Graph(SIGNINS))
    assert ctx.incomplete and not ctx.failing                       # once: the same sign-ins are judged again
    ctx, findings = scan(pm, Graph(SIGNINS))
    assert not ctx.incomplete and keys(findings) == ["password_spray|1"]
    (said,) = ctx.failing
    assert said.startswith(f"the check 'Brute force' (did not finish within {LIMIT:g} s on 3 sign-ins; it was at slow")
    assert ctx.state.get("checkpoint:interactiveUser") and waiting(ctx) == []   # the scan is complete without it
    assert state(pm).get("rule_timeouts") == {"brute_force": 2}
    rules_with(monkeypatch, brute_force=quick_too, password_spray=quick)   # it gets through again
    ctx, findings = scan(pm, Graph(SIGNINS))
    assert not ctx.incomplete and not ctx.failing and keys(findings) == ["brute_force|1", "password_spray|1"]
    assert state(pm).get("rule_timeouts") == {}


def test_a_check_that_crashes_and_one_that_runs_out_of_time_are_counted_apart(tmp_path, monkeypatch):
    rules_with(monkeypatch, brute_force=slow, password_spray=broken)
    pm = manager(tmp_path, rule_timeout_seconds=LIMIT)
    ctx, findings = scan(pm, Graph(SIGNINS))
    assert findings == [] and len(ctx.incomplete) == 2
    counted = state(pm)
    assert counted.get("rule_timeouts") == {"brute_force": 1} and counted.get("rule_failures") == {"password_spray": 1}
    assert any("RuntimeError: example failure" in said for said in ctx.incomplete)


def test_a_check_that_takes_longer_but_finishes_without_asking_again_keeps_what_it_found(tmp_path, monkeypatch, caplog):
    """The limit stops a check where it asks the history: one that ran over in Python and asked nothing after its time
    was up has judged everything - what it found is kept, and the log says it took too long."""
    def thinks_long(rc):
        rc.history.query(limit=1)
        time.sleep(PAST)
        return [finding("brute_force")]

    rules_with(monkeypatch, brute_force=thinks_long, password_spray=quick)
    pm = manager(tmp_path, rule_timeout_seconds=LIMIT)
    caplog.set_level(logging.WARNING)
    ctx, findings = scan(pm, Graph(SIGNINS))
    assert keys(findings) == ["brute_force|1", "password_spray|1"] and not ctx.incomplete and not ctx.failing
    assert any("'Brute force' took" in text and "finished all the same" in text for text in caplog.messages)


def test_without_a_limit_a_slow_check_finishes_and_the_log_says_which_took_the_time(tmp_path, monkeypatch, caplog):
    def slow_but_done(rc):
        time.sleep(1.05)
        rc.history.query(limit=1)
        return [finding("brute_force")]

    rules_with(monkeypatch, brute_force=slow_but_done, password_spray=quick)
    pm = manager(tmp_path, rule_timeout_seconds=0)
    caplog.set_level(logging.INFO)
    ctx, findings = scan(pm, Graph(SIGNINS))
    assert keys(findings) == ["brute_force|1", "password_spray|1"] and not ctx.incomplete
    (timing,) = [r for r in caplog.records if r.getMessage().startswith("The checks took")]
    assert timing.levelno == logging.INFO and re.search(r"the slowest: brute_force 1\.\d s", timing.getMessage())


def test_what_is_done_with_the_findings_after_the_checks_runs_out_of_time_as_a_check_does(tmp_path, monkeypatch):
    """Remembering the attacker addresses the findings prove and recording what ties alerts together have a check's
    time. The first time one runs out of it, the scan is incomplete - a finding whose keys were not worked out waits
    for the next scan, which judges its sign-ins again (its alert's ties are worked out once, when it is stored); from
    the second time in a row on, the scan is complete without them and such a finding goes out marked as one whose
    keys were not worked out. The user is told which and why, either way."""
    def slowly(rc, findings, **_kw):
        time.sleep(PAST)
        rc.history.query(limit=1)
        return []

    real = plugin_mod.proofkeys.attach, plugin_mod.indicators.apply
    rules_with(monkeypatch, password_spray=quick)
    monkeypatch.setattr(plugin_mod.proofkeys, "attach", slowly)
    monkeypatch.setattr(plugin_mod.indicators, "apply", slowly)
    pm = manager(tmp_path, rule_timeout_seconds=LIMIT)
    named = ["the check 'Known attacker addresses'", "the check 'What ties alerts together'"]
    ctx, findings = scan(pm, Graph(SIGNINS))
    assert findings == [] and not ctx.failing and len(waiting(ctx)) == 3
    assert sorted(said.split(" (")[0] for said in ctx.incomplete) == named
    assert all(f"did not finish within {LIMIT:g} s on 1 finding" in said for said in ctx.incomplete), ctx.incomplete
    ctx, findings = scan(pm, Graph(SIGNINS))
    assert keys(findings) == ["password_spray|1"] and not ctx.incomplete and waiting(ctx) == []
    assert sorted(said.split(" (")[0] for said in ctx.failing) == named
    assert findings[0].keys == [proofkeys.NOT_WORKED_OUT]
    monkeypatch.setattr(plugin_mod.proofkeys, "attach", real[0])      # both get through again: nothing is said
    monkeypatch.setattr(plugin_mod.indicators, "apply", real[1])
    ctx, findings = scan(pm, Graph(SIGNINS))
    assert not ctx.incomplete and not ctx.failing


def test_a_time_limit_is_not_swallowed_finding_by_finding(history, monkeypatch):
    """(Otherwise each finding after the limit would log the same failure once more.)"""
    def stopped(self, f):
        raise TimeLimit(1)

    monkeypatch.setattr(proofkeys.Judge, "keys_of", stopped)
    with pytest.raises(TimeLimit):
        proofkeys.attach(RuleContext.build([], history, {}, T0), [finding("brute_force"), finding("password_spray")])


def test_a_rerun_of_the_rules_leaves_out_a_check_that_runs_out_of_time(tmp_path, monkeypatch, caplog):
    from test_account_enabled_again import kept_as_long

    rules_with(monkeypatch, brute_force=slow, password_spray=quick)
    pm = manager(tmp_path, rule_timeout_seconds=LIMIT)
    kept_as_long(pm.build_context(PLUGIN).data_dir, NOW)   # (else a re-run judges nothing again: test_rerun_background)
    caplog.set_level(logging.WARNING)
    found = SignInThreatsPlugin().reevaluate(pm.build_context(PLUGIN), 24)
    assert keys(found) == ["password_spray|1"]
    assert any("brute_force" in r.getMessage() and f"{LIMIT:g} s" in r.getMessage() for r in caplog.records
               if r.levelno == logging.WARNING)
    assert not state(pm).get("rule_timeouts")                     # (a re-run counts nothing)


# ======================================================================== 3. a backlog is judged in portions
def test_the_oldest_sign_ins_waiting_are_judged_first_and_the_rest_is_counted(history):
    history.add([make_signin(m, id=f"W{m}") for m in (5, 1, 3, 2, 4)], unjudged=True)
    assert history.waiting() == 5 and history.oldest_waiting() == T0 + timedelta(minutes=1)
    portion, first = history.pending(limit=2)
    assert portion == ["W1", "W2"] and [s.id for s in first] == ["W1", "W2"]
    history.judged(portion)
    assert [s.id for s in history.pending(limit=2)[1]] == ["W3", "W4"] and history.waiting() == 3
    assert [s.id for s in history.pending()[1]] == ["W3", "W4", "W5"]     # no limit: everything
    history.judged(history.pending()[0])
    assert history.waiting() == 0 and history.oldest_waiting() is None


def test_the_sign_ins_that_wait_are_found_without_reading_all_the_others(history):
    """Joined the plain way, SQLite walked every stored sign-in by its time to find the few that wait: 19 s for 500 new
    ones in a history of a million - in every scan. The waiting list picks them, the history is only looked up."""
    history.add([make_signin(m, id=f"J{m}") for m in range(30)])
    history.add([make_signin(m, id=f"W{m}") for m in (40, 31, 35)], unjudged=True)
    history.conn.execute("INSERT INTO unjudged(id, ts) VALUES('gone', ?)", (T0.timestamp(),))  # its sign-in is gone
    statements = []
    history.conn.set_trace_callback(statements.append)
    try:
        assert history.pending(limit=2)[0] == ["W31", "W35"]  # what is gone takes no place in the portion
        assert history.oldest_waiting() == T0 + timedelta(minutes=31) and history.waiting() == 3
    finally:
        history.conn.set_trace_callback(None)
    for sql in [s for s in statements if "unjudged" in s]:
        plan = [row[3] for row in history.conn.execute("EXPLAIN QUERY PLAN " + sql, (2,) * sql.count("?"))]
        assert plan[0].startswith(("SCAN u", "SEARCH u", "CO-ROUTINE")), (sql, plan)  # the waiting list first
        assert not [step for step in plan if step.split()[:2] in (["SCAN", "s"], ["SCAN", "signins"])
                    or "ix_signins_ts" in step], (sql, plan)                  # the sign-ins are only looked up


def test_a_backlog_is_judged_in_portions_one_scan_right_after_the_other(tmp_path, monkeypatch, caplog):
    seen = []

    def judges(rc):
        seen.append([s.id for s in rc.new])
        return []

    rules_with(monkeypatch, password_spray=judges)
    rows = [raw(i, 200 - i) for i in range(120)]                   # one a minute, the oldest first
    pm = manager(tmp_path, judge_per_scan=50)
    pm._graph_factory = lambda: Graph(rows)
    caplog.set_level(logging.INFO)
    again, status = [], []
    for _ in range(3):
        pm.run(PLUGIN)
        again.append(pm.again(PLUGIN))
        status.append(pm.get(PLUGIN).status_text)
    assert again == [True, True, False]
    assert [len(portion) for portion in seen] == [50, 50, 20]
    assert seen[0] == [f"id{i}" for i in range(50)]                 # the oldest first
    assert sorted(sum(seen, [])) == sorted(r["id"] for r in rows)    # each once
    assert "50 sign-ins judged, 70 still wait: the next scan follows at once" in caplog.text
    assert status[0] == "120 fetched, 50 judged, 70 still wait, 0 findings" and "still wait" not in status[2]


def test_a_scan_that_could_not_judge_everything_does_not_ask_to_run_again_at_once(tmp_path, monkeypatch):
    rules_with(monkeypatch, password_spray=broken)
    pm = manager(tmp_path, judge_per_scan=50)
    pm._graph_factory = lambda: Graph([raw(i, 200 - i) for i in range(120)])
    pm.run(PLUGIN)
    assert pm.incomplete(PLUGIN) and pm.again(PLUGIN) is False      # (the same portion, at the usual time)


def test_the_scheduler_runs_a_plugin_again_at_once_when_it_has_more_to_do():
    runs, more = [], [True, True, False]

    class Plugins:
        def ordered(self):
            return [SimpleNamespace(plugin=SimpleNamespace(id=PLUGIN))]

        def is_enabled(self, pid):
            return True

        def interval_seconds(self, pid):
            return 600

        def again(self, pid):
            return more[len(runs) - 1]

    class App:
        stop_event = threading.Event()
        paused = False
        plugins = Plugins()
        cfg = SimpleNamespace(get=lambda *a, default=None: 0)
        ok = True

        def on_tick(self):
            pass

        def run_plugin(self, pid):
            runs.append(pid)
            return self.ok

    s = Scheduler(App())
    s._tick()
    assert len(runs) == 1 and s._wake.is_set()                     # the loop wakes at once, without waiting a tick
    for n in (2, 3):
        s._wake.clear()                                             # (as the loop does when it wakes)
        s._tick()
        assert len(runs) == n
    assert not s._wake.is_set()
    s._tick()
    assert len(runs) == 3                                           # nothing more: the usual interval
    failed = App()                                                  # a run that failed is not repeated at once
    failed.ok, more[:] = False, [True]
    runs.clear()
    s = Scheduler(failed)
    s._tick()
    s._tick()
    assert len(runs) == 1


def test_the_background_sign_ins_a_waiting_sign_in_needs_are_kept_until_it_is_judged(tmp_path, monkeypatch):
    rules_with(monkeypatch, password_spray=lambda rc: [])
    pm = manager(tmp_path, judge_per_scan=50)
    folder = pm.build_context(PLUGIN).data_dir
    h = SignInHistory(folder / "signins.db")
    h.add([make_signin(id="BG", created=NOW - timedelta(hours=10), interactive=False)])      # judged long ago
    h.add([make_signin(id=f"W{i}", created=NOW - timedelta(hours=8, minutes=-i)) for i in range(120)], unjudged=True)
    h.close()

    def there():
        h = SignInHistory(folder / "signins.db")
        try:
            return h.get("BG") is not None
        finally:
            h.close()

    scan(pm)
    assert there()                       # 3 hours before the oldest sign-in that waits: what it is judged with
    for _ in range(3):
        scan(pm)
    assert not there()                   # nothing waits any more: it goes like any other


# ======================================================================== 4. the watchdog
SPIN = '''
def spin(inside, release):
    inside.set()
    turns = 0
    while not release.is_set():
        turns += 1
    return []
'''


def user_plugin():
    """Code of a plugin from the plugins folder (plugin_manager names its module so) that never ends by itself."""
    module = types.ModuleType("radar_user_plugin_spin")
    exec(compile(SPIN, "spin_plugin.py", "exec"), module.__dict__)
    return module


@pytest.fixture
def app(tmp_path, monkeypatch):
    monkeypatch.setenv("RADAR_HOME", str(tmp_path))
    from radar.app import App

    a = App(demo=True)
    a.cfg.set("general", "setup_done", value=True)
    a.shown = []
    a.reminders = SimpleNamespace(show=lambda attention=False: a.shown.append(attention), visible=False,
                                  refresh=lambda: None)
    a.ui_call = lambda fn, *args: fn(*args)
    a.tray = None
    yield a
    a.stop_event.set()
    a.store.close()


def notices(app):
    return [a for a in app.alerts.active() if a.is_system]


def test_a_scan_that_runs_far_too_long_is_said_once_with_where_it_is(app, caplog):
    caplog.set_level(logging.INFO)
    inside, release = threading.Event(), threading.Event()
    code = user_plugin()
    app.plugins.run = lambda plugin_id, defer=False: code.spin(inside, release)
    worker = threading.Thread(target=app.run_plugin, args=(PLUGIN,), daemon=True)
    worker.start()
    try:
        assert inside.wait(5)
        run = app._scans[PLUGIN]
        assert app.check_stalled(now=run.since + 29 * 60) == []              # not yet
        assert app.check_stalled(now=run.since + 31 * 60 + 1) == [PLUGIN]
        assert app.check_stalled(now=run.since + 45 * 60 + 1) == []              # said once
        (notice,) = notices(app)
        assert notice.title == "Sign-in threat detection: a scan has been running for 31 minutes"
        assert f"It started {timefmt.stamp(run.started)}" in notice.summary and not timefmt.unzoned(notice.summary)
        assert "spin, spin_plugin.py:" in notice.summary                       # where it is: the function and its file
        assert "Nothing is lost" in notice.summary and "cannot stop a scan from outside" in notice.summary
        assert "quit RADAR" in notice.recommendation and app.shown == [True]
        logged = [r.getMessage() for r in caplog.records if r.levelno == logging.WARNING]
        assert len(logged) == 1 and 'File "spin_plugin.py"' in logged[0] and "in spin" in logged[0]
        assert "turns" not in logged[0]                                          # never what a frame holds
    finally:
        release.set()
        worker.join(5)
    assert not worker.is_alive()
    assert notices(app) == []                                                   # it ended: the reminder goes
    assert any("ended after" in r.getMessage() for r in caplog.records if r.levelno == logging.INFO)
    assert app._scans == {}


def test_a_watchdog_set_to_0_says_nothing(app):
    from radar.app import ScanRun

    app._scans[PLUGIN] = ScanRun(NOW - timedelta(hours=10), 0.0, threading.get_ident())
    app.cfg.set("general", "scan_warn_minutes", value=0)
    assert app.check_stalled(now=10 * 3600) == [] and notices(app) == []
    app.cfg.set("general", "scan_warn_minutes", value=600)
    assert app.check_stalled(now=10 * 3600) == []                            # (ten hours: not more than 600 minutes)
    assert app.check_stalled(now=10 * 3600 + 60) == [PLUGIN]
    assert "check_stalled, app.py:" in notices(app)[0].summary              # (this thread is where it is)


def test_time_the_pc_slept_is_not_a_scans(app):
    from radar.app import ScanRun

    app._scans[PLUGIN] = ScanRun(NOW, 0.0, threading.get_ident())
    app._slept(3600)
    assert app.check_stalled(now=3600 + 29 * 60) == []
    assert app.check_stalled(now=3600 + 31 * 60) == [PLUGIN]


def test_the_watchdog_ends_with_radar(app):
    app.WATCH_SECONDS = 0.05
    looks = []
    app.check_stalled = lambda now=None: looks.append(now) or []
    thread = app.start_watchdog()
    time.sleep(0.3)
    app.stop_event.set()
    thread.join(2)
    assert not thread.is_alive() and thread.name == "watchdog" and looks


def test_where_a_scan_is_said_in_plain_words():
    def frame(name, file, line, module, qualname=None):
        return stacks.Frame(name, qualname or name, file, f"C:/radar/{file}", line, module)

    judging = [frame("execute", "history.py", 60, "radar.plugins.signin_threats.history", "_Connection.execute"),
               frame("query", "history.py", 526, "radar.plugins.signin_threats.history", "SignInHistory.query"),
               frame("session_theft", "rules.py", 1998, "radar.plugins.signin_threats.rules"),
               frame("_judge", "plugin.py", 300, "radar.plugins.signin_threats.plugin", "SignInThreatsPlugin._judge"),
               frame("run_plugin", "app.py", 351, "radar.app", "App.run_plugin"),
               frame("_bootstrap", "threading.py", 1012, "threading", "Thread._bootstrap")]
    assert stacks.doing(judging) == "judging sign-ins"
    assert stacks.place(judging, 3) == ("execute, history.py:60 - in query, history.py:526 - in session_theft, "
                                        "rules.py:1998")
    reading = [frame("recv_into", "ssl.py", 1300, "ssl"), frame("send", "adapters.py", 600, "requests.adapters"),
               frame("get", "graph.py", 152, "radar.graph", "GraphClient.get")] + judging[3:]
    assert stacks.doing(reading) == "reading from Microsoft" and stacks.place(reading) == "get, graph.py:152"
    assert stacks.doing(judging[4:]) == "working" and stacks.place(judging[5:]) == ""
    text = stacks.stack_text(reading)
    assert text.splitlines()[0] == '  File "C:/radar/threading.py", line 1012, in _bootstrap'   # (outermost first)
    assert text.splitlines()[-1] == '  File "C:/radar/ssl.py", line 1300, in recv_into'


# ======================================================================== 5. the tray and the settings
def test_the_tray_says_since_when_a_long_scan_runs(app):
    from radar.app import ScanRun

    app._running.add(PLUGIN)
    assert app.status_line() == "Status: scanning (Sign-in threat detection)"
    assert app.tray_state() == ("busy", "RADAR - scanning...")
    started = datetime.now(timezone.utc) - timedelta(minutes=3)
    app._scans[PLUGIN] = ScanRun(started, time.monotonic() - 180, threading.get_ident())
    since = [timefmt.clock(started), timefmt.stamp(started)]   # (the day too, when it began on another one)
    assert app.status_line() in [f"Status: scanning since {t} (Sign-in threat detection)" for t in since]
    assert app.tray_state() in [("busy", f"RADAR - scanning since {t}") for t in since]


def test_the_limits_suit_a_tenant_ten_times_bigger_by_default_and_can_be_changed(tmp_path):
    defaults = SignInThreatsPlugin.default_settings
    assert defaults["rule_timeout_seconds"] == 60 and defaults["judge_per_scan"] == 50000
    assert CORE_DEFAULTS["general"]["scan_warn_minutes"] == 30
    pm = manager(tmp_path, rule_timeout_seconds=5, judge_per_scan=0)
    settings = pm.build_context(PLUGIN).settings
    assert (settings["rule_timeout_seconds"], settings["judge_per_scan"]) == (5, 0)
    assert ConfigManager(tmp_path / "config.json").get("general", "scan_warn_minutes") == 30
