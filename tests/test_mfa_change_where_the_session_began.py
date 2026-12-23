"""A session used from two networks is a guess about the second one. The side where the person did the MFA is not
"proven an attacker's": a phone that goes from mobile data to the Wi-Fi at home does not make the method registered on
it moments before High. A replay's other side still does, and so does a hosting network the MFA came through.

And what the person's laptop does in the background says nothing about a stranger, whichever of the two came first; one
scan after days off names every account the attacker used. Whole runs of the check with a real alert store. Example
data only."""
from datetime import timedelta

import pytest

from scan_cuts_signins import (AMSTERDAM, BASE, BG, CARRIED, MONTREAL, PEOPLE, VPS_CA, base_world, cut_run, iso,
                               mfa_change, one_scan, report, user_target)

A, B, C, D = PEOPLE[:4]
NEW = PEOPLE[5]
T = BASE + timedelta(hours=1)
SEC, PORTAL = "19db86c3-b2b9-44cc-b339-36da233a3be2", "0000000c-0000-0000-c000-000000000000"
IOS = dict(os_="Ios", browser="Mobile Safari 18.0")
EVIL = dict(os_="Linux", browser="Firefox 140.0")
MOBILE, X, V6 = "192.0.2.140", "203.0.113.150", "2001:db8::66"


def m(n):
    return timedelta(minutes=n)


def lap(p):
    return dict(ip=p.home_ip, device=p.laptop, managed=True)


def every(hours):
    return [BASE + m(30 * k) for k in range(1, hours * 2)]


def mfachg(r):
    return [a for k, a in r.end_state()["alerts"].items() if k.startswith("mfachg")]


def told(r):
    return [x for x in r.announced() if x[1].startswith("mfachg")]


def onboarding(began):
    w = base_world(3)
    w.accounts.append(NEW.info(created=iso(BASE - timedelta(days=1)), mfa_registered=False, mfa_methods=[]))
    w.audit(T - m(20), "Admin registered security info", loggedByService="Authentication Methods",
            initiatedBy={"user": {"id": C.user_id, "userPrincipalName": C.upn, "ipAddress": C.home_ip}},
            targetResources=[user_target(NEW)],
            resultReason="Admin registered temporary access pass method for user")
    w.signin(T, NEW, ip=MOBILE, place=began, session="ph", steps=("Temporary Access Pass",), app="My Signins",
             app_id=SEC, **IOS)
    mfa_change(w, T + m(3), NEW, MOBILE)
    w.signin(T + m(25), NEW, ip=NEW.home_ip, session="ph", steps=CARRIED, **IOS)
    w.signin(T + m(400), B, **lap(B))
    return w.finish()


@pytest.mark.parametrize("began", [MONTREAL, dict(country="FR", city="Paris", lat=48.86, lon=2.35, asn=64520)],
                         ids=["same country", "roaming"])
@pytest.mark.parametrize("late", [False, True])
def test_a_new_employees_phone_changing_network_is_not_high(tmp_path, began, late):
    w = onboarding(began)
    r = one_scan(tmp_path / "x", w) if late else cut_run(tmp_path / "x", w, every(8))
    [a] = mfachg(r)
    assert a["severity"] <= 2 and len(told(r)) <= 1, (a["severity"], a["factors"], told(r))


def test_a_method_registered_from_the_other_side_of_a_replay_is_high(tmp_path):
    w = base_world(3)
    w.signin(T, A, session="s", **dict(ip=A.home_ip))
    w.signin(T + m(20), A, ip=X, place=VPS_CA, session="s", steps=CARRIED, **EVIL)
    mfa_change(w, T + m(25), A, X)
    w.signin(T + m(400), B, **lap(B))
    [a] = mfachg(cut_run(tmp_path / "x", w.finish(), every(8)))
    assert a["severity"] == 3, a["factors"]


@pytest.mark.parametrize("place", [VPS_CA, AMSTERDAM], ids=["same country", "abroad"])
def test_a_method_registered_through_the_proxy_that_did_the_mfa_is_high(tmp_path, place):
    w = base_world(3)
    w.signin(T, A, ip=X, place=place, session="s", **EVIL)
    mfa_change(w, T + m(5), A, X)
    w.signin(T + m(30), A, ip="192.0.2.200", place=MONTREAL, session="s", steps=CARRIED, **EVIL)
    w.signin(T + m(400), B, **lap(B))
    [a] = mfachg(cut_run(tmp_path / "x", w.finish(), every(8)))
    assert a["severity"] == 3, a["factors"]


@pytest.mark.parametrize("page", [139, 142, 143, 147])
def test_a_background_token_for_a_page_does_not_hide_the_stranger(tmp_path, page):
    out = []
    for with_page in (False, True):
        w = base_world(3)
        for k in range(12):
            w.signin(T - m(50) + m(20 * k), A, BG, **lap(A), steps=CARRIED, session="home")
        if with_page:
            w.signin(T + m(page), A, BG, **lap(A), steps=CARRIED, session="home", app="Microsoft App Access Panel",
                     app_id=PORTAL)
        w.signin(T + m(141), A, ip=V6, place=MONTREAL, session="za", steps=("Password",), **EVIL)
        for k in range(4):
            w.signin(T + m(150 + 20 * k), A, BG, ip=V6, place=MONTREAL, session="za", steps=CARRIED, **EVIL)
        mfa_change(w, T + m(145), A, "192.0.2.1")
        w.signin(T + m(400), C, **lap(C))
        out += [a["severity"] for a in mfachg(cut_run(tmp_path / f"x{with_page}", w.finish(), every(8)))]
    assert out[0] == out[1], out


def test_one_scan_after_nine_days_off_names_every_account_the_attacker_used(tmp_path):
    w = base_world(4)
    ev = dict(ip=X, place=VPS_CA, **EVIL)
    for n, t in enumerate((T, T + timedelta(days=9))):
        w.signin(t, A, code=500121, steps=("Password",), failed_step="Mobile app notification", session=f"r{n}", **ev)
        report(w, t + m(1), A)
    w.signin(T + m(60), B, session="b", steps=CARRIED, **ev)
    w.signin(T + timedelta(days=9, minutes=60), C, session="c", steps=CARRIED, **ev)
    for h in range(0, 24 * 9 + 30, 3):
        w.signin(BASE + timedelta(hours=h, minutes=10), D, **lap(D), steps=CARRIED)
    r = one_scan(tmp_path / "x", w.finish())
    named = {s for k, a in r.end_state()["alerts"].items() if k.startswith("hostile-ip") for s in a["subjects"]}
    assert named == {B.upn, C.upn}
