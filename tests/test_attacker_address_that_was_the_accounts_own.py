"""An address an attacker used can be other people's own: a hotel's, a flat share's, a VPN's exit. What such an account
did there before the attacker came, or does there from an address of its own, is no sign-in "from a known attacker
address" (hostile_reuse), and a method it registers there is no attacker's (mfa_change). What an attacker can bring about
himself - a sign-in of hours ago, a device registered just now - does not make the address the account's own.

Example data only: contoso.com, documentation addresses, documentation AS numbers."""
from datetime import timedelta

import pytest

from conftest import T0, make_signin
from radar.plugins.signin_threats import indicators, rules
from radar.plugins.signin_threats.indicators import Indicator
from radar.plugins.signin_threats.models import AccountChange
from radar.plugins.signin_threats.rules import RuleContext
from scan_cuts_signins import BASE, BG, CARRIED, LAGOS, PEOPLE, VPS_CA, base_world, cut_run
from scan_cuts_signins import mfa_change as change_in

ANNA = dict(user_id="u1", upn="anna@contoso.com")
BOB = dict(user_id="u2", upn="bob@contoso.com")
LAPTOP = dict(trust_type="Azure AD joined", compliant=True, os="Windows10", browser="Edge 131.0")
HOME = dict(ip="198.51.100.124", asn=64501, country="FI", city="Helsinki")
HOTEL = dict(ip="203.0.113.150", asn=64511, country="NL", city="Amsterdam")
PHONE = dict(os="iOS", browser="Mobile Safari")
BACKGROUND = dict(interactive=False, client_app="Mobile Apps and Desktop clients")
PAGE = "19db86c3-b2b9-44cc-b339-36da233a3be2"
DAY = 1440


def weeks_before(history):
    for who, device in ((ANNA, "lap1"), (BOB, "lap2")):
        history.add([make_signin(-DAY * d, **who, **HOME, **LAPTOP, device_id=device) for d in range(3, 20)])


def attacker_came(history, minutes=0, victim=ANNA):
    when = T0 + timedelta(minutes=minutes)
    history.add_indicators([Indicator("ip", HOTEL["ip"], "session_theft", "a stolen session", indicators.HIGH,
                                      victim["user_id"], victim["upn"], when, when + timedelta(days=7), "theft", when)])


def reuse(history, signins, minutes=120):
    history.add(list(signins))
    return rules.hostile_reuse(RuleContext.build(list(signins), history, {}, T0 + timedelta(minutes=minutes)))


def named(found):
    return sorted({s for f in found for s in f.subjects})


# ============================================================ the alert about the address
def test_background_activity_that_ended_before_the_attacker_came_is_no_reuse(history):
    weeks_before(history)
    attacker_came(history)
    assert reuse(history, [make_signin(-DAY * d, **BOB, **HOTEL, **PHONE, **BACKGROUND) for d in range(2, 6)]) == []


def test_a_guest_of_days_whose_phone_goes_on_after_the_attacker_came_is_no_reuse(history):
    weeks_before(history)
    attacker_came(history)
    assert reuse(history, [make_signin(m, **BOB, **HOTEL, **PHONE, **BACKGROUND)
                           for m in range(-5 * DAY, 100, 300)]) == []


@pytest.mark.parametrize("minutes", [(-60, 30), (30,)], ids=["since an hour before", "since after"])
def test_background_activity_that_reaches_past_the_attacker_s_coming_is_reuse(history, minutes):
    weeks_before(history)
    attacker_came(history)
    assert named(reuse(history, [make_signin(m, **BOB, **HOTEL, **PHONE, **BACKGROUND) for m in minutes])) == [
        "bob@contoso.com"]


def test_what_was_tried_and_who_signed_in_by_hand_from_there_in_the_days_before_still_counts(history):
    """(the attacker may have been at work there before he was first noticed)"""
    weeks_before(history)
    attacker_came(history)
    [f] = reuse(history, [make_signin(-2 * DAY, **BOB, **HOTEL, **PHONE),
                          make_signin(-2 * DAY, user_id="u3", upn="carl@contoso.com", **HOTEL, error_code=50126)])
    assert f.subjects == ["bob@contoso.com", "carl@contoso.com"]


def test_a_person_at_home_there_for_weeks_is_no_reuse_by_hand_or_mistyping(history):
    weeks_before(history)
    history.add([make_signin(-DAY * d, **BOB, **HOTEL, **PHONE) for d in range(8, 20)])
    attacker_came(history)
    assert reuse(history, [make_signin(-DAY, **BOB, **HOTEL, **PHONE), make_signin(60, **BOB, **HOTEL, **PHONE),
                           make_signin(59, **BOB, **HOTEL, **PHONE, error_code=50126)]) == []


def test_a_phone_beside_the_account_s_own_laptop_there_is_no_reuse(history):
    weeks_before(history)
    attacker_came(history)
    assert reuse(history, [make_signin(30, **BOB, **HOTEL, **LAPTOP, device_id="lap2", **BACKGROUND),
                           make_signin(35, **BOB, **HOTEL, **PHONE)]) == []


def test_whole_scans_make_no_alert_of_a_phone_behind_the_same_vpn_days_before(tmp_path):
    w = base_world(3)
    a, b, c = PEOPLE[:3]
    for d in range(1, 4):
        for h in range(5):
            w.signin(BASE + timedelta(days=d, hours=h, minutes=5), b, BG, ip=HOTEL["ip"], place=VPS_CA, steps=CARRIED,
                     session="pb", os_="Ios", browser="Mobile Safari", client="Mobile Apps and Desktop clients")
    w.signin(BASE + timedelta(days=6), a, ip=HOTEL["ip"], place=VPS_CA, session="za")
    for h in range(0, 24 * 6 + 2, 3):
        w.signin(BASE + timedelta(hours=h, minutes=10), c, BG, ip=c.home_ip, device=c.laptop, managed=True, steps=CARRIED)
    w.signin(BASE + timedelta(days=6, hours=2), c, ip=c.home_ip, device=c.laptop, managed=True)
    r = cut_run(tmp_path / "run", w.finish(), [BASE + timedelta(hours=2 * k) for k in range(1, 74)])
    assert r.indicators() and not [k for k in r.end_state()["alerts"] if k.startswith("hostile-ip")]


# ============================================================ a method registered from the address
def judge(history, signins, minutes=60):
    history.add(list(signins))
    history.add_changes([AccountChange(id="c1", created=T0, user_id="u1", upn="anna@contoso.com", kind="method_added",
                                       detail="User registered Authenticator App", actor="anna@contoso.com",
                                       actor_ip=HOTEL["ip"])])
    [f] = rules.mfa_change(RuleContext.build(list(signins), history, {}, T0 + timedelta(minutes=minutes)))
    return any("proven an attacker's" in t for _p, t in f.factors)


def page(**kw):
    """The security-info page in a browser that sends no device id."""
    return make_signin(-1, **{**ANNA, **HOTEL, "os": "Windows10", "browser": "Firefox 140.0", "app_id": PAGE, **kw})


def test_a_method_registered_where_the_account_s_own_laptop_is_at_work_is_not_the_attacker_s(history):
    weeks_before(history)
    attacker_came(history, -600, BOB)
    assert not judge(history, [make_signin(m, **ANNA, **HOTEL, **LAPTOP, device_id="lap1", **BACKGROUND)
                               for m in (-50, -5, 20)] + [page()])


def test_a_method_registered_at_an_address_used_for_weeks_is_not_the_attacker_s(history):
    history.add([make_signin(-DAY * d, **ANNA, **HOTEL, **PHONE) for d in range(1, 20)])
    attacker_came(history, -600, BOB)
    assert not judge(history, [])


def test_a_device_that_became_the_account_s_own_while_it_was_running_there_is_its_own(history):
    """A new laptop, at work without a pause for 20 hours: known (12 h) at the change, not when its run began."""
    weeks_before(history)
    attacker_came(history, -600, BOB)
    there = {**HOTEL, "asn": HOME["asn"]}
    assert not judge(history, [make_signin(-60 * k, **ANNA, **there, **LAPTOP, device_id="new", **BACKGROUND)
                               for k in range(20, -1, -1)])


@pytest.mark.parametrize("trust", ["Azure AD registered", "Azure AD joined"])
def test_a_device_the_attacker_registered_just_now_vouches_for_nothing(history, trust):
    weeks_before(history)
    attacker_came(history, -600, BOB)
    fresh = make_signin(-20, **ANNA, **HOTEL, os="Windows10", browser="Edge 131.0", device_id="evil", trust_type=trust)
    assert judge(history, [fresh, page()])


def test_a_sign_in_from_there_hours_ago_vouches_for_nothing(history):
    weeks_before(history)
    attacker_came(history, -300, BOB)
    assert judge(history, [make_signin(-420, **ANNA, **HOTEL, **PHONE), page()])


def test_the_account_the_proof_is_about_cannot_have_been_at_home_there(history):
    """A day after the attacker's first sign-in as anna the address is in what her account used - by him."""
    weeks_before(history)
    attacker_came(history, -DAY, ANNA)
    assert judge(history, [make_signin(m, **ANNA, **HOTEL, **PHONE) for m in (-DAY, -600)] + [page()])


def test_a_method_registered_before_the_attacker_was_there_is_not_his(tmp_path):
    """Anna registers a method behind a VPN exit at 11:00. Bob, signed in at home since 10:00, has his session stolen:
    it is used from that exit at 13:00. The proof begins with that, not with bob's own sign-in at home."""
    w = base_world(3)
    a, b, c = PEOPLE[:3]
    t = BASE + timedelta(hours=1)
    w.signin(t, b, ip=b.home_ip, device=b.laptop, managed=True, session="sb")
    w.signin(t + timedelta(minutes=58), a, ip=HOTEL["ip"], place=LAGOS, session="za", os_="Ios", browser="Mobile Safari",
             app="My Signins", app_id=PAGE)
    change_in(w, t + timedelta(minutes=60), a, HOTEL["ip"])
    w.signin(t + timedelta(minutes=180), b, ip=HOTEL["ip"], place=LAGOS, session="sb", os_="Linux",
             browser="Firefox 140.0", steps=CARRIED)
    w.signin(t + timedelta(minutes=300), c, ip=c.home_ip, device=c.laptop, managed=True)
    r = cut_run(tmp_path / "run", w.finish(), [BASE + timedelta(minutes=30 * k) for k in range(1, 16)])
    [f] = [x for k, x in r.end_state()["alerts"].items() if k.startswith("mfachg")]
    assert r.indicators() and not any("proven an attacker's" in t for _p, t in f["factors"])


def test_a_proof_begins_with_the_alert_s_first_sign_in_from_that_address(history):
    weeks_before(history)
    home = make_signin(-240, **BOB, **HOME, **LAPTOP, device_id="lap2", session_id="s")
    stolen = [make_signin(m, **BOB, **HOTEL, os="Linux", browser="Firefox 140.0", session_id="s") for m in (60, 80)]
    history.add([home, *stolen])
    rc = RuleContext.build([home, *stolen], history, {}, T0 + timedelta(minutes=90))
    [mark] = indicators.derive(rc, rules.session_theft(rc))
    assert mark.begun == stolen[0].created
