"""While the first scan's baseline is owed (the page limit cut it short; the scans right after it read the rest) no check
runs: what the checks judge from the store - the wrong passwords of the last hours, the attempts that came of age - they
would judge against the part of the baseline read so far. The first scan with all of it judges what waits, and what
came of age meanwhile - the same alerts as a first scan that read the baseline whole.

Example data only (contoso.com, documentation addresses)."""
from datetime import timedelta

from scan_cuts_signins import BASE, PEOPLE, TORONTO, Radar, base_world, one_scan

PROXIES = dict(country="NL", city="Amsterdam", lat=52.37, lon=4.90)


def typos_at_home():
    """Twelve accounts, each with ten days of its own sign-ins from home on its work laptop (the baseline). An hour
    before the first scan each mistypes once at home, on that laptop: no campaign - all from addresses, a network and
    devices the accounts know."""
    w = base_world(12)
    for p in PEOPLE[:12]:
        w.signin(BASE - timedelta(minutes=70), p, ip=p.home_ip, place=TORONTO, code=50126, steps=(),
                 failed_step="Password", device=p.laptop, device_name=f"LAPTOP-{p.n:02d}", managed=True)
    return w.finish()


def spray_before_the_first_scan():
    """The same twelve accounts - and an hour before the first scan wrong passwords for all of them within 17 minutes
    from residential proxies abroad, each from an address and network of its own: a slow spray."""
    w = base_world(12)
    for n, p in enumerate(PEOPLE[:12]):
        w.signin(BASE - timedelta(minutes=70) + timedelta(minutes=1.5 * n), p, ip=f"203.0.113.{100 + n}",
                 place=dict(PROXIES, asn=64700 + n), code=50126, steps=(), failed_step="Password")
    return w.finish()


def spray_alerts(radar):
    return {k: (a["severity"], a["score"]) for k, a in radar.end_state()["alerts"].items() if k.startswith("slowspray")}


def test_typos_at_home_are_no_slow_spray_whether_the_first_scan_reads_the_baseline_whole_or_in_parts(tmp_path):
    w = typos_at_home()
    whole = one_scan(tmp_path / "whole", w)
    assert not spray_alerts(whole)
    # the first scan reads the 14 newest sign-ins (the twelve typos and two of the baseline): the baseline is owed
    radar = Radar(tmp_path / "parts", w, settings={"max_pages_per_run": 2}, page_size=7)
    first = radar.scan(w.start)
    assert first.again                                               # (owed: the scans right after it complete it)
    radar.settle(w.start)
    radar.settle(w.end)
    assert not spray_alerts(radar), radar.scans[0].found


def test_a_scan_that_owes_the_baseline_runs_no_check(tmp_path):
    w = spray_before_the_first_scan()
    radar = Radar(tmp_path, w, settings={"max_pages_per_run": 2}, page_size=7)
    first = radar.scan(w.start)
    assert first.again and first.found == {}


def test_a_slow_spray_before_the_first_scan_is_told_once_the_baseline_is_read_in_parts_as_read_whole(tmp_path):
    w = spray_before_the_first_scan()
    whole = one_scan(tmp_path / "whole", w)
    told = spray_alerts(whole)
    assert len(told) == 1
    radar = Radar(tmp_path / "parts", w, settings={"max_pages_per_run": 2}, page_size=7)
    radar.settle(w.start)
    radar.settle(w.end)
    assert spray_alerts(radar) == told
