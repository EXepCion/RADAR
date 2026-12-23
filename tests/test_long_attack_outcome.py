"""What came of an attack is looked for after its LAST attempt - an attack that goes on for hours and then gets in got in.

A brute force, a password spray and a round of MFA prompts are each counted in their busiest window (one attack, however
long it goes on); what came of it - the sign-in from where the attempts came, the prompts' sign-in completed - is looked
for from the attack's first attempt up to a window after its last one (brute force: window_minutes, a spray: two
windows, MFA prompts: COMPLETED_AFTER), not after its busiest window's last attempt: the sign-in five minutes after the
last of hours of guessing is the guess that worked. One scan reading it all and scans every 10 minutes alike, and a scan
that reads it again changes nothing. Example data only."""
from datetime import timedelta

import pytest
from scan_cuts_signins import (AMSTERDAM, MONTREAL, PASSWORD_ONLY, PEOPLE, PUSH, base_world, cut_run, failed_password,
                               one_scan, reread_problems)
from test_scan_cuts_signins import ATTACKER, at, denials

A = PEOPLE[0]


def brute_world(success_after=5):
    """Wrong passwords for one account from 203.0.113.90 every two minutes from 10:00 to 12:40 (81), then a successful
    sign-in from there ``success_after`` minutes after the last one."""
    w = base_world(2)
    for k in range(81):
        failed_password(w, at(2 * k), A, "203.0.113.90")                       # 10:00 .. 12:40
    w.signin(at(160 + success_after), A, ip="203.0.113.90", place=AMSTERDAM, steps=PUSH)
    return w.finish(after=timedelta(minutes=10))


def spray_world():
    """Wrong passwords for six accounts in turn from 203.0.113.80 every two minutes from 10:00 to 13:40, then the first
    account signs in from there five minutes after the last attempt."""
    w = base_world(6)
    for k in range(111):
        failed_password(w, at(2 * k), PEOPLE[k % 6], "203.0.113.80", browser="Python Requests 2.31")
    w.signin(at(225), A, ip="203.0.113.80", place=AMSTERDAM, steps=PASSWORD_ONLY)
    return w.finish(after=timedelta(minutes=10))


def fatigue_world():
    """MFA prompts denied every three minutes from 203.0.113.21 from 10:00 to 12:30 (51), then the sign-in completed
    from there ten minutes after the last one - by whoever sent them."""
    w = base_world(2)
    denials(w, at(0), A, "203.0.113.21", n=51)
    w.signin(at(160), A, ip="203.0.113.21", place=MONTREAL, session="fat", **ATTACKER)
    return w.finish(after=timedelta(minutes=10))


def alerts(radar, prefix):
    return {k: a for k, a in radar.end_state()["alerts"].items() if k.startswith(prefix)}


def test_a_long_brute_force_that_gets_in_is_told_as_one(tmp_path):
    keys = list(one_scan(tmp_path / "one", brute_world()).end_state()["alerts"])
    assert any(k.startswith("brute-success|") for k in keys), keys


def test_a_sign_in_more_than_a_window_after_the_last_attempt_is_no_outcome_of_it(tmp_path):
    keys = list(one_scan(tmp_path / "one", brute_world(success_after=65)).end_state()["alerts"])
    assert any(k.startswith("brute|") for k in keys) and not any(k.startswith("brute-success|") for k in keys), keys


def test_a_long_spray_that_gets_somebody_in_names_them(tmp_path):
    [(_key, spray)] = alerts(one_scan(tmp_path / "one", spray_world()), "spray|").items()
    assert spray["fields"]["Successful sign-ins from IP"] == A.upn and spray["score"] == 90


def test_a_long_round_of_prompts_completed_from_its_address_got_somebody_in(tmp_path):
    [(_key, fatigue)] = alerts(one_scan(tmp_path / "one", fatigue_world()), "mfa-fatigue|").items()
    assert any("whoever sent the prompts got in" in str(t) for _p, t in fatigue["factors"]), fatigue["factors"]


@pytest.mark.parametrize("build, prefix", [(brute_world, "brute"), (spray_world, "spray|"),
                                           (fatigue_world, "mfa-fatigue|")])
def test_scans_every_10_minutes_and_a_scan_that_reads_it_again_come_to_the_same(tmp_path, build, prefix):
    def rated(radar):
        return {k: (a["severity"], a["score"], a["fields"].get("Successful sign-ins from IP", "")) for k, a in
                alerts(radar, prefix).items()}

    want = rated(one_scan(tmp_path / "one", build()))
    world = build()
    radar = cut_run(tmp_path / "cut", world, [at(k) for k in range(5, int((world.end - at(0)).total_seconds() // 60), 10)])
    assert rated(radar) == want
    assert reread_problems(radar, world.end - timedelta(minutes=1)) == []
