"""The right password stopped by MFA ("Correct password used, sign-in not completed") is judged once settle_minutes (15)
have passed since the attempt. A scan that reads the attempt before then leaves it to a later scan - and the next scan
judges it, however late that one comes: the PC asleep overnight, RADAR closed over the weekend, a long scan interval.
What settled after the line up to where the last scan whose findings reached the alert store judged the attempts
(SignInHistory.settled_line, rules.SETTLING) is owed a judgement: the end is that of one scan reading it all, and that of
scans on time. Before any such line is kept (the first scan after an update from a build that kept none) a scan judges
as that build did - the last window_hours (3): no flood of what the history holds. A re-run of the rules keeps to its
own windows, and moves no line.

Example data only: contoso.com, documentation addresses."""
from datetime import timedelta

import pytest

from radar.plugins.signin_threats import rules
from radar.plugins.signin_threats.history import SignInHistory
from radar.plugins.signin_threats.rules import RuleContext
from scan_cuts_signins import LAGOS, PEOPLE, Radar, base_world, cut_run, differences, one_scan
from test_scan_cuts_signins import ATTACKER, at
from test_signin_review import person
from test_stopped_password_timing import NOON, completed, key, scan, stopped

LINE = "password_not_completed"
PAUSES = {"4 hours": timedelta(hours=4), "a night": timedelta(hours=14), "a weekend": timedelta(hours=60)}


def minutes(pause: timedelta) -> float:
    return pause / timedelta(minutes=1)


def delivered(history, new, after, settings=None):
    """One scan ``after`` minutes past noon that read ``new``, as the plug-in runs it: what it finds - and, once that is
    in the alert store, the line up to where it judged the attempts settled, kept in the history."""
    found = scan(history, new, after, settings)
    rc = RuleContext.build([], history, settings or {}, NOON + timedelta(minutes=after))
    history.set_settled_lines({LINE: rules.SETTLING[LINE](rc)})
    return found


def told(found):
    return [(f.key, f.score, str(f.severity), f.summary, f.title) for f in found]


# ============================================================ sign-in by sign-in
@pytest.mark.parametrize("pause", PAUSES.values(), ids=PAUSES)
def test_an_attempt_read_before_it_settled_is_judged_by_the_next_scan_however_late(history, pause):
    """Read a minute after it was made - too fresh: it may still be completed. The next scan comes after the pause with
    nothing new: it tells the attempt, as one scan reading it all then tells it, and as a scan on time told it."""
    alice = person(history, 1)
    attempt = stopped(0, alice)
    assert delivered(history, [attempt], 1) == []
    late = delivered(history, [], minutes(pause) + 1)
    assert [f.key for f in late] == [key(attempt)]
    one = SignInHistory(":memory:")
    try:
        person(one, 1)
        assert told(late) == told(scan(one, [attempt], minutes(pause) + 1))      # one scan reading it all
    finally:
        one.close()
    on_time = SignInHistory(":memory:")
    try:
        person(on_time, 1)
        assert told(late) == told(scan(on_time, [attempt], 16))                     # a scan on time
    finally:
        on_time.close()
    assert history.settled_line(LINE) == NOON + timedelta(minutes=minutes(pause) + 1 - 15)


@pytest.mark.parametrize("pause", PAUSES.values(), ids=PAUSES)
def test_an_attempt_the_person_completed_during_the_pause_is_not_reported(history, pause):
    alice = person(history, 1)
    assert delivered(history, [stopped(0, alice)], 1) == []
    assert delivered(history, [completed(20, alice)], minutes(pause) + 1) == []


def test_a_scan_whose_findings_never_reached_the_alert_store_leaves_the_line_where_it_was(history):
    """The scan at 12:16 judged the attempt, but its alert never reached the alert store (RADAR closed before it
    delivered it): the line stays where the scan at 12:01 left it - the scan the next morning still tells it."""
    alice = person(history, 1)
    attempt = stopped(0, alice)
    assert delivered(history, [attempt], 1) == []
    assert [f.key for f in scan(history, [], 16)] == [key(attempt)]          # (found - but never delivered)
    assert history.settled_line(LINE) == NOON - timedelta(minutes=14)
    assert [f.key for f in delivered(history, [], 14 * 60)] == [key(attempt)]
    assert history.settled_line(LINE) == NOON + timedelta(hours=14, minutes=-15)


def test_the_line_is_never_moved_back_and_each_check_has_its_own(history):
    line = NOON + timedelta(hours=3)
    assert history.settled_line(LINE) is None
    history.set_settled_lines({LINE: line})
    history.set_settled_lines({LINE: line - timedelta(hours=1), "mfa_report": line - timedelta(hours=2)})
    assert history.settled_line(LINE) == line
    assert history.settled_line("mfa_report") == line - timedelta(hours=2)
    history.set_settled_lines({LINE: line + timedelta(minutes=10)})
    assert history.settled_line(LINE) == line + timedelta(minutes=10)
    assert history.settled_line("slow_spray") is None and history.spray_settled() is None


def test_the_slow_spray_line_a_history_already_holds_stays_its_line(history):
    """A history the build before wrote holds the slow spray's line as "spray_settled": it is that check's line."""
    line = NOON + timedelta(hours=3)
    history.conn.execute("INSERT OR REPLACE INTO meta(key, value) VALUES('spray_settled', ?)", (repr(line.timestamp()),))
    history.conn.commit()
    assert history.settled_line("slow_spray") == line == history.spray_settled()
    history.set_settled_lines({"slow_spray": line - timedelta(minutes=5)})
    assert history.spray_settled() == line
    history.set_spray_settled(line + timedelta(minutes=5))
    assert history.settled_line("slow_spray") == line + timedelta(minutes=5)
    assert history.settled_line(LINE) is None


def test_a_run_of_the_rules_by_itself_keeps_to_its_window_and_moves_no_line(history):
    """A re-run of the rules (plugin.reevaluate: the run after an update, --rescore) is no scan: it does not go by the
    line the scans kept - it judges the last window_hours up to now, as before."""
    alice = person(history, 1)
    attempt = stopped(0, alice)
    history.add([attempt])
    history.set_settled_lines({LINE: NOON - timedelta(minutes=14)})
    rc = RuleContext.build([], history, {}, NOON + timedelta(hours=4))
    rc.rerun = True                                                   # (as the plug-in's re-run sets it)
    assert rules.password_not_completed(rc) == []
    rc = RuleContext.build([], history, {}, NOON + timedelta(hours=2))
    rc.rerun = True
    assert [f.key for f in rules.password_not_completed(rc)] == [key(attempt)]  # (within its window: as before)
    assert history.settled_line(LINE) == NOON - timedelta(minutes=14)


def test_the_first_scan_after_an_update_from_a_build_without_the_line_judges_as_that_build(history):
    """No line kept yet (the build before kept none): the scan judges the last window_hours, as that build did - not
    everything the history holds. From the first delivered scan on, the line is kept."""
    alice = person(history, 1)
    old = stopped(0, alice)
    assert scan(history, [old], 1) == []                                       # (read by the build before)
    assert history.settled_line(LINE) is None
    assert delivered(history, [], 4 * 60 + 1) == []                            # no flood: as that build judged
    fresh = stopped(4 * 60 + 2, alice)
    assert delivered(history, [fresh], 4 * 60 + 3) == []
    assert [f.key for f in delivered(history, [], 20 * 60)] == [key(fresh)]    # (owed from the line on)


def test_a_view_of_the_history_that_is_no_scan_goes_by_no_line(history):
    """rules.HistoryView: the history without the scans' lines - the check keeps to its own window (what the scans
    owe is theirs). The attack overview of the last 24 hours, opened after a pause before the first scan after it is
    delivered, holds no attempt of 30 hours ago through it."""
    from radar.plugins.signin_threats.overview import ongoing_attacks

    alice = person(history, 1)
    attempt = stopped(0, alice)
    assert delivered(history, [attempt], 1) == []
    assert rules.password_not_completed(RuleContext.build([], rules.HistoryView(history), {},
                                                          NOON + timedelta(hours=4))) == []
    assert [f.key for f in rules.password_not_completed(RuleContext.build([], history, {}, NOON + timedelta(hours=4)))
            ] == [key(attempt)]
    view = RuleContext.build([], rules.HistoryView(history), {}, NOON + timedelta(hours=30))
    assert not ongoing_attacks(view, hours=24).password_known
    assert [k.account for k in ongoing_attacks(view, hours=36).password_known] == ["user1@contoso.com"]


# ============================================================ the plug-in, scans cut by a pause
A = PEOPLE[0]
IP = "203.0.113.91"


def stopped_world(pause: timedelta, completed_after: float | None = None):
    """The right password stopped by MFA from Lagos at 10:00, never completed (or completed ``completed_after`` minutes
    later, from there); the scans end ``pause`` after the last listing."""
    w = base_world(2)
    w.signin(at(0), A, ip=IP, place=LAGOS, code=50074, steps=("Password",),
             failure="Strong Authentication is required.", **ATTACKER)
    if completed_after is not None:
        from scan_cuts_signins import PUSH
        w.signin(at(completed_after), A, ip=IP, place=LAGOS, steps=PUSH, **ATTACKER)
    return w.finish(after=pause)


@pytest.mark.parametrize("pause", PAUSES.values(), ids=PAUSES)
def test_the_plugin_judges_it_after_the_pause_as_one_scan_reading_it_all(tmp_path, pause):
    """A scan 50 seconds after the attempt reads it; then no scan until the pause is over (and scans every five minutes
    before the pause, the attempt still too fresh in all of them): the same alerts as one scan reading it all."""
    reference = one_scan(tmp_path / "one", stopped_world(pause))
    want = reference.end_state()
    assert [k for k in want["alerts"] if k.startswith("pwok|")]
    for n, times in enumerate([[at(0) + timedelta(seconds=50)], [at(1), at(5), at(10)]]):
        got = cut_run(tmp_path / f"cut{n}", stopped_world(pause), times).end_state()
        assert differences(want, got) == [], times


@pytest.mark.parametrize("pause", PAUSES.values(), ids=PAUSES)
def test_the_plugin_reports_no_attempt_the_person_completed_during_the_pause(tmp_path, pause):
    want = one_scan(tmp_path / "one", stopped_world(pause, completed_after=20)).end_state()
    got = cut_run(tmp_path / "cut", stopped_world(pause, completed_after=20), [at(1)]).end_state()
    assert not [k for k in got["alerts"] if k.startswith("pwok|")]
    assert differences(want, got) == []


def line_of(radar, rule_id=LINE):
    history = SignInHistory(radar.data_dir / "signins.db")
    try:
        return history.settled_line(rule_id)
    finally:
        history.close()


def test_the_plugin_keeps_the_line_of_each_delivered_scan(tmp_path):
    w = stopped_world(timedelta(hours=14))
    radar = Radar(tmp_path, w)
    radar.settle(w.start)
    assert line_of(radar) == w.start - timedelta(minutes=15)
    radar.scan(at(1))
    assert line_of(radar) == at(1) - timedelta(minutes=15)
    assert not [k for k in radar.end_state()["alerts"] if k.startswith("pwok|")]
    radar.scan(at(14 * 60))
    assert [k for k in radar.end_state()["alerts"] if k.startswith("pwok|")]
    assert line_of(radar) == at(14 * 60) - timedelta(minutes=15)


def test_the_plugin_moves_no_line_while_the_baseline_is_owed(tmp_path):
    w = stopped_world(timedelta(hours=14))
    radar = Radar(tmp_path, w, settings={"max_pages_per_run": 2}, page_size=7)
    first = radar.scan(w.start)
    assert first.again and line_of(radar) is None                       # (owed: no check ran)
    radar.settle(w.start)
    assert line_of(radar) == w.start - timedelta(minutes=15)


def test_the_plugins_attack_overview_keeps_to_its_hours_after_a_pause(tmp_path):
    """The attack overview of the last 24 hours, opened 30 hours after the scan that read the attempt (before the first
    scan after the pause): it does not list the attempt - the scan after the pause judges it."""
    import copy
    import threading
    from unittest import mock

    from radar.plugin_api import PluginContext, PluginState
    from scan_cuts_signins import LOG, PLUGIN

    w = stopped_world(timedelta(hours=40))
    radar = Radar(tmp_path, w)
    radar.settle(w.start)
    radar.scan(at(1))
    later = at(30 * 60)
    ctx = PluginContext(plugin_id=PLUGIN, graph=radar.graph, settings=copy.deepcopy(radar.settings),
                        enabled_rules=radar.rules, state=PluginState(radar.store, PLUGIN), data_dir=radar.data_dir,
                        log=LOG, stop_event=threading.Event(), defer=True)
    with mock.patch.object(PluginContext, "now", lambda _self: later):
        assert not radar.plugin.ongoing(ctx, 24).password_known
        assert [k.account for k in radar.plugin.ongoing(ctx, 36).password_known] == [A.upn]
    radar.scan(later)
    assert [k for k in radar.end_state()["alerts"] if k.startswith("pwok|")]


def test_a_check_given_up_owes_nothing_for_what_the_scans_were_complete_without(tmp_path, monkeypatch):
    """A check that fails scan after scan is given up (plugin.RULE_GIVE_UP): the scans are complete without it - and
    its line moves with them. Mended, it judges from there on, not from a line so far back that it might not get
    through again (a check out of time is given up the same way)."""
    from radar.plugins.signin_threats import plugin as plugin_module

    w = stopped_world(timedelta(hours=14))
    radar = Radar(tmp_path, w)
    radar.settle(w.start)
    def broken(rc):
        raise RuntimeError("broken")

    monkeypatch.setattr(plugin_module, "RULES", [rules.RuleDef(r.meta, broken) if r.meta.id == LINE else r
                                                 for r in plugin_module.RULES])
    for k in range(1, plugin_module.RULE_GIVE_UP):
        assert radar.scan(at(k)).incomplete
        assert line_of(radar) == w.start - timedelta(minutes=15)                  # (not delivered: owed)
    given_up = at(plugin_module.RULE_GIVE_UP)
    assert not radar.scan(given_up).incomplete
    assert line_of(radar) == given_up - timedelta(minutes=15)


def test_switched_off_the_check_owes_nothing_and_switched_on_again_judges_from_then_on(tmp_path):
    """Switched off while the attempt comes: the scans move the line all the same - switched on again two days later,
    it judges from the last scan on, not the attempts of the days it was off (as before)."""
    w = stopped_world(timedelta(days=2))
    w.rules_off.add(LINE)
    radar = Radar(tmp_path, w)
    radar.settle(w.start)
    radar.scan(at(1))
    radar.scan(at(60))                                                   # (the attempt settled by then)
    assert line_of(radar) == at(45)
    radar.rules = radar.rules | {LINE}
    radar.scan(at(2 * 24 * 60))
    assert not [k for k in radar.end_state()["alerts"] if k.startswith("pwok|")]
    assert line_of(radar) == at(2 * 24 * 60 - 15)
