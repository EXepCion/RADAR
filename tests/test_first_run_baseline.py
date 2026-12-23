"""The baseline is the baseline whichever scan reads it: a first run whose import the page limit cuts short is completed
by the scans after it - what they read of the baseline is never judged, and what the first run is to judge waits until
the baseline is all there (judged on a part of it, a sign-in from a new country could pass as known). Example data
only."""
import logging
from datetime import timedelta

from radar.plugin_api import PluginState
from radar.plugins.signin_threats.plugin import JUDGE_FROM, SignInThreatsPlugin
from scan_cuts_signins import AMSTERDAM, BASE, HAND, PEOPLE, PUSH, Radar, base_world, one_scan

T = BASE + timedelta(hours=1)   # 10:00 local
A = PEOPLE[0]
LIMITED = dict(settings={"max_pages_per_run": 2}, page_size=2)


def alerts(radar):
    return radar.end_state()["alerts"]


def test_the_baseline_read_by_the_scans_after_the_first_raises_nothing(tmp_path):
    """Six accounts with ten days of their own sign-ins from home, nothing else: no alert, read whole or in pages of 2
    sign-ins, 2 pages a scan (no "Wave of unusual sign-ins" from their own home network on a baseline day)."""
    w = base_world(6).finish()
    plain = one_scan(tmp_path / "one", w)
    limited = one_scan(tmp_path / "limited", w, **LIMITED)
    assert sorted(alerts(limited)) == sorted(alerts(plain)) == []


def test_a_new_country_on_the_first_day_is_judged_with_the_whole_baseline(tmp_path):
    w = base_world(3)
    w.signin(T, A, ip="203.0.113.31", place=AMSTERDAM, steps=PUSH)
    w.finish()
    plain = one_scan(tmp_path / "one", w)
    limited = one_scan(tmp_path / "limited", w, **LIMITED)
    assert f"country|{A.user_id}|NL" in alerts(plain)
    assert sorted(alerts(limited)) == sorted(alerts(plain))


def test_while_the_baseline_is_read_nothing_is_judged_and_the_next_scan_follows_at_once(tmp_path, caplog):
    w = base_world(3).finish()
    radar = Radar(tmp_path, w, **LIMITED)
    with caplog.at_level(logging.INFO):
        first = radar.scan(w.start)
    assert first.again and first.found == {}
    assert "The baseline is not read completely yet (the page limit)" in caplog.text
    state = PluginState(radar.store, "signin_threats")
    assert state.get(JUDGE_FROM + HAND)                       # the first run's cutoff, kept for the scans after it
    radar.settle(w.start)
    assert not radar.scans[-1].again                           # complete: judged, nothing more asked for


def test_an_installation_from_before_has_no_cutoff_and_reads_as_before(tmp_path):
    w = base_world(1).finish()
    radar = Radar(tmp_path, w)
    radar.settle(w.start)
    state = PluginState(radar.store, "signin_threats")
    state.delete(JUDGE_FROM + HAND)                            # (1.0.15 kept none)
    ctx = type("Ctx", (), {"state": state})()
    assert SignInThreatsPlugin._judge_from(ctx, HAND) is None
    state.set(JUDGE_FROM + HAND, "not a time")
    assert SignInThreatsPlugin._judge_from(ctx, HAND) is None
    radar.settle(w.end)                                        # (scans on)
