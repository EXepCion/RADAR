"""The day's "Correct password used" alert is never raised by the attacker address it proved itself.

The right password stopped by MFA twice in one day from the same address (a country the account knows -, on a
network it never used), at 10:00 and 12:00, never completed. One scan reading both: one alert of the day; the mark it
proves counts against neither attempt - Medium 60. Scans every 10 minutes: the 12:00 attempt is read by the 12:05 scan
and judged by the 12:15 scan (settle_minutes), when the 10:00 attempt has proved the mark - by the same alert: it does
not count (RuleContext.judged_for), the alert stays Medium 60 and is told once. Another account's attempt from there
later still meets the mark. Example data only."""
from datetime import timedelta

from scan_cuts_signins import PEOPLE, base_world, cut_run, one_scan, reread_problems, single_cuts
from test_scan_cuts_signins import ATTACKER, at

A, B = PEOPLE[:2]
IP = "203.0.113.95"
TORONTO_NEW_NET = dict(country="CA", city="Toronto", lat=43.65, lon=-79.38, asn=64520)
MARK = "Known attacker address"


def world(other=False):
    w = base_world(2)
    for m in (0, 120):
        w.signin(at(m), A, ip=IP, place=TORONTO_NEW_NET, code=50074, steps=("Password",),
                 failure="Strong Authentication is required.", **ATTACKER)
    if other:
        w.signin(at(150), B, ip=IP, place=TORONTO_NEW_NET, code=50074, steps=("Password",),
                 failure="Strong Authentication is required.", **ATTACKER)
    return w.finish(after=timedelta(minutes=40))


def pwok(radar, who=A):
    return radar.end_state()["alerts"][f"pwok|{who.user_id}|2026-11-10"]


def marked(alert) -> bool:
    return any(str(t).startswith(MARK) for _p, t in alert["factors"])


def told(radar):
    return [(key.split("|")[0], level, score) for _at, key, level, score in radar.announced()]


def test_the_day_alert_is_not_raised_by_its_own_proof(tmp_path):
    one = one_scan(tmp_path / "one", world())
    want = pwok(one)
    assert not marked(want)
    assert want["severity"] == 2, want
    cut = cut_run(tmp_path / "cut", world(), [at(k) for k in range(5, 180, 10)])
    got = pwok(cut)
    assert told(cut) == told(one), (told(one), told(cut))     # one scan tells Medium once; so does the cut
    assert not marked(got), got["factors"]
    assert (got["severity"], got["score"]) == (want["severity"], want["score"])


def test_every_split_a_restart_and_a_scan_that_reads_it_again_end_alike(tmp_path):
    one = one_scan(tmp_path / "one", world())
    want = pwok(one)
    cuts = single_cuts(world()) + [[at(17), at(125), at(135)]]
    for n, times in enumerate(cuts):
        radar = cut_run(tmp_path / f"cut{n}", world(), times, restart_before=[1] if n == len(cuts) - 1 else ())
        got = pwok(radar)
        assert not marked(got) and (got["severity"], got["score"]) == (want["severity"], want["score"]), times
        assert told(radar) == told(one), times
        assert reread_problems(radar, at(170)) == [], times


def test_another_account_tried_from_there_later_still_meets_the_mark(tmp_path):
    for name, radar in (("one", one_scan(tmp_path / "one", world(other=True))),
                        ("cut", cut_run(tmp_path / "cut", world(other=True), [at(k) for k in range(5, 200, 10)]))):
        assert not marked(pwok(radar)), name
        assert marked(pwok(radar, B)), name
