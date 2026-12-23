"""A new address used by several accounts is one alert while it is new - also over midnight, whatever the scans.

A brand-new address 203.0.113.70: two accounts sign in from it at 23:00 and 23:20 on Tuesday, a third at 00:30 on
Wednesday - that one rated higher (Entra saw an anomalous token). new_shared_ip rates the address by every sign-in of its
time as a new address, the worst standing for them, and keys its alert by the day of the FIRST of them (Tuesday): one
alert, told again when it gets worse - one scan reading it all, a scan before midnight, scans every 10 minutes, every
split in two, a scan that reads it again. Example data only."""
from datetime import timedelta

from scan_cuts_signins import (MONTREAL, PEOPLE, PUSH, base_world, cut_run, differences, one_scan, regular_cuts,
                               reread_problems, single_cuts)
from test_scan_cuts_signins import ATTACKER, at

A, B, C = PEOPLE[:3]
IP = "203.0.113.70"


def world():
    w = base_world(3)
    w.signin(at(780), A, ip=IP, place=MONTREAL, steps=PUSH)                    # Tue 23:00
    w.signin(at(800), B, ip=IP, place=MONTREAL, steps=PUSH)                    # Tue 23:20
    w.signin(at(870), C, ip=IP, place=MONTREAL, steps=PUSH,                    # Wed 00:30
             risk_events=("anomalousToken",), **ATTACKER)
    return w.finish(after=timedelta(minutes=10))


def shared(radar):
    return sorted(k for k in radar.end_state()["alerts"] if k.startswith(f"sharedip|{IP}|"))


def test_one_new_address_is_one_alert_whatever_the_scans(tmp_path):
    want = shared(one_scan(tmp_path / "one", world()))
    assert want == [f"sharedip|{IP}|2026-11-10"]
    got = shared(cut_run(tmp_path / "cut", world(), [at(820)]))                 # a scan at Tue 23:40
    assert got == want


def test_every_split_and_scans_every_10_minutes_end_alike_and_tell_it_at_most_as_it_gets_worse(tmp_path):
    reference = one_scan(tmp_path / "one", world())
    want = reference.end_state()
    key = f"sharedip|{IP}|2026-11-10"
    cuts = single_cuts(world()) + [times for times in regular_cuts(world(), (10,)) if times]
    for n, times in enumerate(cuts):
        radar = cut_run(tmp_path / f"cut{n}", world(), times)
        assert shared(radar) == [key], times
        got = radar.end_state()["alerts"][key]
        assert (got["severity"], got["score"]) == (want["alerts"][key]["severity"], want["alerts"][key]["score"])
        told = [(level, score) for _at, k, level, score in radar.announced() if k == key]
        assert told == sorted(set(told)), told       # (said again only when worse: never the same twice)
    radar = cut_run(tmp_path / "again", world(), [at(820)])
    assert reread_problems(radar, at(890)) == []


def test_read_late_the_next_morning_it_is_the_same_one_alert(tmp_path):
    reference = one_scan(tmp_path / "one", world()).end_state()
    late = cut_run(tmp_path / "late", world(), [at(790)]).end_state()   # 23:10, then nothing until the end
    assert [d for d in differences(reference, late) if "sharedip" in d] == []
