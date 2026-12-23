"""An address proved an attacker's again after its proof expired is news: an alert of its own, told also when the first
one was dismissed. And a stored proof that cannot be read stops nothing.

Whole runs of the check with a real alert store. Example data only."""
import sqlite3
from datetime import timedelta

import pytest

from scan_cuts_signins import (BASE, CARRIED, LAGOS, PEOPLE, Radar, base_world, cut_run, mfa_change, report)

A, B, C = PEOPLE[:3]
X = "203.0.113.150"
T = BASE + timedelta(hours=1)
SEC = "19db86c3-b2b9-44cc-b339-36da233a3be2"
PORTAL = "0000000c-0000-0000-c000-000000000000"
EVIL = dict(os_="Linux", browser="Firefox 140.0")


def LAPTOP(p):
    return dict(ip=p.home_ip, device=p.laptop, managed=True)


def m(n):
    return timedelta(minutes=n)


def d(n):
    return timedelta(days=n)


def every(w, hours, step=30):
    return [BASE + m(step * k) for k in range(1, int(hours * 60 / step))]


def alerts(r):
    return r.end_state()["alerts"]


def mfachg(al):
    return [a for k, a in al.items() if k.startswith("mfachg")]


@pytest.mark.parametrize("off", [False, True])
def test_reported_prompt_again_after_the_mark_expired(tmp_path, off):
    w = base_world(4)
    ev = dict(ip=X, place=LAGOS, **EVIL)
    for t in (T, T + d(9)):
        w.signin(t, A, code=500121, steps=("Password",), failed_step="Mobile app notification", session="r", **ev)
        report(w, t + m(1), A)
    w.signin(T + m(60), B, session="b", steps=CARRIED, **ev)
    w.signin(T + d(9) + m(60), C, session="c", steps=CARRIED, **ev)
    w.signin(T + d(9) + m(200), B, **LAPTOP(B))
    for h in range(0, 24 * 9, 2):   # (a tenant at work: every scan has something to judge)
        w.signin(BASE + timedelta(hours=h, minutes=10), PEOPLE[3], ip=PEOPLE[3].home_ip, device=PEOPLE[3].laptop, managed=True, steps=CARRIED)
    times = [BASE + timedelta(hours=h) for h in range(1, 24)]
    if not off:
        times += [BASE + timedelta(hours=h) for h in range(24, 24 * 9 + 6, 4)]
    r = cut_run(tmp_path / "x", w.finish(), times)
    assert len([k for k in alerts(r) if k.startswith("hostile-ip")]) == 2


def test_it_is_told_after_the_first_was_dismissed_and_radar_was_off(tmp_path):
    """The alert of day 0 dismissed, the attacker back on day 9 on another account."""
    w = base_world(4)
    ev = dict(ip=X, place=LAGOS, **EVIL)
    for t in (T, T + d(9)):
        w.signin(t, A, code=500121, steps=("Password",), failed_step="Mobile app notification", session="r", **ev)
        report(w, t + m(1), A)
    w.signin(T + m(60), B, session="b", steps=CARRIED, **ev)
    w.signin(T + d(9) + m(60), C, session="c", steps=CARRIED, **ev)
    w.signin(T + d(9) + m(200), B, **LAPTOP(B))
    w.finish()
    r = Radar(tmp_path / "x", w); r.settle(w.start)
    for h in range(1, 24): r.settle(BASE + timedelta(hours=h))
    r.center.dismiss([a.id for a in r.center.active()])
    r.settle(w.end)
    assert [k for at, k, _s, _p in r.announced() if k.startswith("hostile-ip") and at > T + d(8)]


@pytest.mark.parametrize("row", ["{}", "[]", "not json", '{"kind": "ip"}'])
def test_a_proof_that_cannot_be_read_stops_no_scan(tmp_path, row):
    w = base_world(3)
    w.signin(T, B, ip=X, place=LAGOS, session="b", **EVIL)
    w.signin(T + m(60), A, ip=X, place=LAGOS, session="a", steps=CARRIED, **EVIL)
    mfa_change(w, T + m(61), A, X)
    w.signin(T + m(200), C, **LAPTOP(C))
    w.finish()
    r = Radar(tmp_path / "x", w)
    r.settle(w.start)
    c = sqlite3.connect(r.data_dir / "signins.db")
    c.execute("INSERT INTO indicators(kind,value,source,user_id,ts,expires,data) VALUES('ip',?,'s','u',?,?,?)",
              (X, w.start.timestamp() - 60, w.start.timestamp() + 9e5, row))
    c.commit()
    c.close()
    for t in every(w, 5):
        r.settle(t)
    assert mfachg(alerts(r)) and not any(s.incomplete for s in r.scans)
