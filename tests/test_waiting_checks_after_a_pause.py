"""A check that judges what a scan read only once what it waits for had time to come judges it after a pause - the PC
asleep overnight, RADAR closed over the weekend - as one scan reading it all does. Where the next scan would find it only
through its own window up to now, the line up to where the last scan whose findings reached the alert store judged it
keeps it owed (rules.SETTLING, SignInHistory.settled_line):

- a reported MFA prompt whose sign-in is not in the log yet stands at Medium, "judged again when it arrives" (it waits
  wait_minutes, 120 - longer than the audit log is read again, 90): read by a scan more than an hour and a half after
  the report together with a newer audit entry, then a weekend off - the scan on Monday judges it (no sign-in came:
  High), as one scan reading it all does;
- an admin role activation whose address has no sign-in on record yet waits wait_minutes (60) for it: set longer than
  the audit log is read again, the same.

And what needs no line, with the same pauses: an attack whose success the scan after the pause reads (a brute force, a
password spray, MFA prompts) is judged again with it; background activity from a new country is told at once, and the
sign-in by hand there that the scan after the pause reads takes its place (merged into its New country alert) - as
scans on time end.

Example data only: contoso.com, documentation addresses."""
from datetime import datetime, timedelta, timezone

import pytest

from scan_cuts_signins import (AMSTERDAM, MONTREAL, PEOPLE, PUSH, base_world, cut_run, differences, one_scan, pim,
                               report)
from test_scan_cuts_signins import ATTACKER, at, background_abroad, brute, denials, spray

PAUSES = {"4 hours": timedelta(hours=4), "a night": timedelta(hours=14), "a weekend": timedelta(hours=60)}
A, B, C, D = PEOPLE[:4]


def alerts(radar, prefix):
    return {k: v for k, v in radar.end_state()["alerts"].items() if k.startswith(prefix)}


# ============================================================ reported prompt
def reported_then(pause: timedelta):
    """C reports a prompt at 10:00 (listed 10:02) whose sign-in never shows up; D reports one at 11:35 (listed 11:37):
    the audit bookmark is 11:35 after a scan at 11:40 - read again from 10:05 on."""
    w = base_world(4)
    report(w, at(0), C)
    report(w, at(95), D)
    return w.finish(after=pause)


@pytest.mark.parametrize("pause", PAUSES.values(), ids=PAUSES)
def test_a_reported_prompt_that_waits_for_its_sign_in_is_judged_after_the_pause(tmp_path, pause):
    reference = one_scan(tmp_path / "one", reported_then(pause))
    want = alerts(reference, f"mfa-report|{C.user_id}|")
    assert [(a["severity"], a["score"]) for a in want.values()] == [(3, 75)]       # no sign-in came: High
    cut = cut_run(tmp_path / "cut", reported_then(pause), [at(100)])
    assert differences(reference.end_state(), cut.end_state()) == []


# ============================================================ role activation
def activation_then(pause: timedelta):
    """B activates a role at 10:00 from 203.0.113.161 (listed 10:02) - no sign-in from there ever comes; C activates one
    at 11:35 (listed 11:37). Activations wait 150 minutes for their sign-in."""
    w = base_world(3)
    w.settings = {"role_activation": {"wait_minutes": 150}}
    pim(w, at(0), B, ip="203.0.113.161")
    pim(w, at(95), C)
    return w.finish(after=pause)


@pytest.mark.parametrize("pause", PAUSES.values(), ids=PAUSES)
def test_an_activation_that_waits_for_its_sign_in_is_judged_after_the_pause(tmp_path, pause):
    reference = one_scan(tmp_path / "one", activation_then(pause))
    assert alerts(reference, f"roleact-foreign|{B.user_id}|")
    cut = cut_run(tmp_path / "cut", activation_then(pause), [at(100)])
    assert differences(reference.end_state(), cut.end_state()) == []


# ============================================================ no line needed
def brute_force_got_in():
    """Twelve wrong passwords for A from one address, two minutes apart; five minutes after the last, a sign-in from
    there. (The scan after the failures: 10:23.)"""
    return brute(12, success_after=5), at(23), f"brute-success|{A.user_id}|"


def spray_got_in():
    """Wrong passwords for six accounts from one address within ten minutes; twenty minutes later A signs in from
    there. (The scan after the failures: 10:11.)"""
    w = spray(6)
    w.signin(at(30), A, ip="203.0.113.80", place=AMSTERDAM, steps=PUSH)
    return w, at(11), "spray|203.0.113.80|"


def prompts_then_in():
    """Three MFA prompts for A denied within six minutes; at 10:20 the sign-in is completed from there. (The scan after
    the prompts: 10:07.)"""
    w = base_world(2)
    denials(w, at(0), A, "203.0.113.70")
    w.signin(at(20), A, ip="203.0.113.70", place=MONTREAL, steps=PUSH, **ATTACKER)
    return w, at(7), f"mfa-fatigue|{A.user_id}|"


ATTACKS = {"brute force": brute_force_got_in, "password spray": spray_got_in, "MFA fatigue": prompts_then_in}


@pytest.mark.parametrize("pause", PAUSES.values(), ids=PAUSES)
@pytest.mark.parametrize("attack", sorted(ATTACKS))
def test_an_attack_whose_outcome_the_scan_after_the_pause_reads_is_judged_with_it(tmp_path, attack, pause):
    """The attack is read and told by a scan right after it; what came of it (the success from its address) is read by
    the scan after the pause - which judges the attack's day again with it, as one scan reading it all judges it. (The
    proof keys a told alert left in the store follow the scan that told it, as with scans on time: not compared.)"""
    def world():
        w, _scan, _key = ATTACKS[attack]()
        return w.finish(after=pause)

    _w, after_attack, key = ATTACKS[attack]()
    reference = one_scan(tmp_path / "one", world())
    assert alerts(reference, key)
    cut = cut_run(tmp_path / "cut", world(), [after_attack])
    assert alerts(cut, key)
    assert [d for d in differences(reference.end_state(), cut.end_state()) if not d.startswith("keys:")] == []


@pytest.mark.parametrize("pause", PAUSES.values(), ids=PAUSES)
def test_the_sign_in_by_hand_the_scan_after_the_pause_reads_takes_the_background_alerts_place(tmp_path, pause):
    """The phone's background sign-ins in Sao Paulo are read and told at once; the sign-in by hand there half an hour
    after the first of them is read by the scan after the pause: it takes the background alert's place, as when a scan
    reads it on time. (Against one scan reading it all only within non_interactive_max_catchup_hours, 6: one scan that
    reads more hours at once reads the background sign-ins beyond that as a backlog, after the sign-in by hand - another
    matter than a pause.)"""
    def world():
        w = background_abroad(by_hand_after=30)
        w.end = w.listing_times()[-1] + pause
        return w

    background = at(13) + timedelta(seconds=20)                       # (the background read, told at once)
    paused = cut_run(tmp_path / "paused", world(), [background])
    assert alerts(paused, f"country-bg|{A.user_id}|")[f"country-bg|{A.user_id}|BR"]["status"] == "muted"
    on_time = cut_run(tmp_path / "on_time", world(), [background, at(31)])
    assert differences(on_time.end_state(), paused.end_state()) == []
    if pause < timedelta(hours=6):
        reference = one_scan(tmp_path / "one", world())
        assert differences(reference.end_state(), paused.end_state(), merged_ok=True) == []


# ============================================================ LIMIT: sign-ins that wait for an "Account enabled"
def test_limit_what_waited_for_an_account_enabled_is_let_go_when_the_copy_is_read_again(tmp_path, monkeypatch):
    """LIMIT, pinned: Entra says an account the copy of the accounts calls disabled is enabled, and the audit watch has
    not logged "Account enabled" yet - its sign-ins wait (plugin._recheck_disabled; scans on time then say the one made
    while it was still disabled: test_account_enabled_again). The PC sleeps longer than account_sync_hours (12): the
    scan after the night reads the copy again (it says enabled) - and lets go what waited for the copy before: the
    sign-in made while the account was disabled is never said. One scan reading it all after the night says nothing
    either (before the copy it reads nothing is said: AccountDirectory.disabled_at). A fix keeps what waits across a new
    copy and places it with the copy it waited under and the audit watch's events (accounts.py with plugin.py)."""
    from radar.plugins.signin_threats.accounts import AccountDirectory
    from test_account_enabled_again import Graph, context, desk, event, ids, raw, scan, setup, state_alerts, write_events

    now = datetime.now(timezone.utc)
    first = now - timedelta(hours=14)                            # the scan before the night

    def said(folder, copy_read_again):
        monkeypatch.setenv("RADAR_HOME", str(folder / "home"))     # (each run's data folder: inside this test's own)
        pm, ctx = setup(folder, [desk()], first - timedelta(hours=3))
        graph = Graph([raw("while", first - timedelta(hours=2, minutes=30)), raw("after", first - timedelta(hours=1))])
        assert state_alerts(scan(ctx, graph, at=first)) == [] and graph.users            # (they wait)
        if copy_read_again:  # (the night: the copy is read again - it says enabled now)
            AccountDirectory({desk().user_id: desk(enabled=True)}, now - timedelta(minutes=10)).save(
                ctx.data_dir / "accounts.json")
        write_events(ctx, [event("Account enabled", first - timedelta(hours=2))])      # (logged meanwhile)
        return [ids(f) for f in state_alerts(scan(context(pm), Graph([]), at=now))]

    assert said(tmp_path / "same copy", False) == [{"while"}]       # (the copy not read again: said, as on time)
    assert said(tmp_path / "copy read again", True) == []           # (the limit: never said)
