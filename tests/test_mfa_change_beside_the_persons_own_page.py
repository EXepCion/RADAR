"""A sign-in of the person's own to a security-info page - the laptop at home or in the office gets a token for one in
the background all day - hides neither the attacker's address the audit log names nor the stranger who signed in just
before the change.

Whole runs of the check with a real alert store. Example data only."""
from datetime import timedelta

import pytest

from scan_cuts_signins import (AMSTERDAM, BASE, BG, CARRIED, LAGOS, PEOPLE, base_world, cut_run, mfa_change,
                               one_scan)

A, B, C = PEOPLE[:3]
X, V6 = "203.0.113.150", "2001:db8::66"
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


def phished(page):
    w = base_world(3)
    w.signin(T, B, ip=X, place=AMSTERDAM, session="zb")                          # bob phished: X is proven
    w.signin(T + m(60), A, ip=X, place=AMSTERDAM, session="za", steps=CARRIED)   # ... and anna's session used from X
    w.signin(T + m(130), A, BG, **LAPTOP(A), steps=CARRIED, session="home",
             **(dict(app="Microsoft App Access Panel", app_id=PORTAL) if page else {}))
    mfa_change(w, T + m(150), A, X)                                              # her new method, from X (audit log)
    w.signin(T + m(400), C, **LAPTOP(C))
    return w.finish()


@pytest.mark.parametrize("page", [True, False])
@pytest.mark.parametrize("late", [True, False])
def test_the_persons_page_at_home_does_not_hide_the_attackers_address(tmp_path, page, late):
    w = phished(page)
    al = alerts(one_scan(tmp_path / "o", w) if late else cut_run(tmp_path / "x", w, every(w, 8)))
    [a] = [a for k, a in al.items() if k.startswith("mfachg")]
    assert a["severity"] == 3


def test_nor_does_one_opened_in_the_office(tmp_path):
    w = base_world(3)
    w.settings["trusted_ips"] = {"198.51.100.200": "Office"}
    w.signin(T, B, ip=X, place=AMSTERDAM, session="zb")
    w.signin(T + m(60), A, ip=X, place=AMSTERDAM, session="za", steps=CARRIED)
    w.signin(T + m(130), A, BG, ip="198.51.100.200", steps=CARRIED, session="home", app="Microsoft App Access Panel", app_id=PORTAL)
    mfa_change(w, T + m(150), A, X)
    w.signin(T + m(400), C, **LAPTOP(C))
    [a] = mfachg(alerts(cut_run(tmp_path / "x", w.finish(), every(w, 8))))
    assert a["severity"] == 3


def test_a_stranger_who_signed_in_just_before_the_change_is_not_hidden_by_an_older_page(tmp_path):
    """The attacker has anna's password: his sign-in by hand (IPv6, strange client) is asked to register a method (the
    registration interrupt: no sign-in to the page of its own). Her laptop got an access-panel token 45 min before."""
    out = []
    for page in (False, True):
        w = base_world(3)
        for k in range(12):
            w.signin(T - m(50) + m(20 * k), A, BG, **LAPTOP(A), steps=CARRIED, session="home")
        if page:
            w.signin(T + m(100), A, BG, **LAPTOP(A), steps=CARRIED, session="home", app="Microsoft App Access Panel", app_id=PORTAL)
        w.signin(T + m(144), A, ip=V6, place=LAGOS, session="za", steps=("Password",), **EVIL)
        mfa_change(w, T + m(145), A, "192.0.2.1")
        w.signin(T + m(400), C, **LAPTOP(C))
        [a] = mfachg(alerts(cut_run(tmp_path / f"x{page}", w.finish(), every(w, 8))))
        out.append((a["severity"], V6 in str(a["factors"])))
    assert out[0] == out[1] and out[1][1]


@pytest.mark.parametrize("page_minutes, by_hand", [(5, True), (40, True), (40, False)])
def test_the_persons_new_phone_beside_the_page_on_their_laptop_stays_quiet(tmp_path, page_minutes, by_hand):
    """The everyday case: the page open on the laptop at home, the new phone signs in on the same network, its
    Authenticator is registered (the audit entry names an address of Microsoft's own)."""
    w = base_world(3)
    w.signin(T + m(145 - page_minutes), A, *([] if by_hand else [BG]), **LAPTOP(A), session="home", steps=CARRIED,
             app="My Signins", app_id=SEC)
    w.signin(T + m(143), A, ip=A.home_ip, os_="Ios", browser="Mobile Safari 18.0", session="phone")
    mfa_change(w, T + m(145), A, "192.0.2.1")
    w.signin(T + m(400), C, **LAPTOP(C))
    [a] = mfachg(alerts(cut_run(tmp_path / "x", w.finish(), every(w, 8))))
    assert a["severity"] <= 1
