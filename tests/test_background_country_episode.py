"""The "Background activity from new country" alert is about all of the episode - not what scans read in its first hour.

A device of the account active in the background from Sao Paulo from 10:00 to 11:30 (a country the account never was
in), no sign-in by hand there; at 11:30 another machine with the account's token from another address there (Entra saw
an anomalous token). One scan reading it all: one alert about all of it, rated by the worst. A scan whose first new
background sign-in from there lies more than an hour after the episode began finds the country in the account's
baseline only through that episode (the background sign-ins of the 24 hours before it): it judges the episode from its
beginning again (new_country_background) - the alert says what one scan says, whatever the scans: every 10 minutes,
every split in two, one late scan, a scan that reads it again. Example data only."""
from datetime import timedelta

from scan_cuts_signins import BG, CARRIED, PEOPLE, SAO_PAULO, base_world, cut_run, one_scan, reread_problems, single_cuts
from test_scan_cuts_signins import ATTACKER, at

A = PEOPLE[0]
PHONE = dict(os_="Android 14", browser="Chrome Mobile 140.0", device=A.phone, device_name="PHONE-01")


def world():
    w = base_world(2)
    for m in (0, 20, 40, 70):
        w.signin(at(m), A, BG, ip="203.0.113.61", place=SAO_PAULO, steps=CARRIED, session="bg-1", **PHONE)
    # 11:30: the account's token on another machine, from another address there - Entra saw an anomalous token
    w.signin(at(90), A, BG, ip="203.0.113.62", place=SAO_PAULO, steps=CARRIED, session="bg-2",
             risk_events=("anomalousToken",), **ATTACKER)
    return w.finish(after=timedelta(minutes=10))


def background(radar):
    return radar.end_state()["alerts"][f"country-bg|{A.user_id}|BR"]


def same(got, want) -> bool:
    return (got["summary"], got["evidence"], got["severity"], got["score"]) == (
        want["summary"], want["evidence"], want["severity"], want["score"])


def test_the_background_alert_is_the_same_whatever_the_scans(tmp_path):
    want = background(one_scan(tmp_path / "one", world()))
    got = background(cut_run(tmp_path / "cut", world(), [at(k) for k in range(5, 100, 10)]))
    assert got["summary"] == want["summary"]
    assert got["evidence"] == want["evidence"]
    assert (got["severity"], got["score"]) == (want["severity"], want["score"])


def test_every_split_a_late_scan_and_a_scan_that_reads_it_again_end_alike(tmp_path):
    want = background(one_scan(tmp_path / "one", world()))
    cuts = single_cuts(world()) + [[at(5)], [at(75)], [at(5), at(80)], [at(45), at(95)]]
    for n, times in enumerate(cuts):
        radar = cut_run(tmp_path / f"cut{n}", world(), times)
        assert same(background(radar), want), times
        assert reread_problems(radar, at(99)) == [], times
