"""What made a scan hold back stays there for the scans that judge the same again: background wrong passwords are kept
30 days, the background sign-ins that succeeded only 3 hours - the rules that weigh a wrong password against what the
person did meanwhile read those by the runs of activity (SignInHistory.activity), which are kept as long as the wrong
passwords. A wrong password put right in the background, the person's own laptop on that network, a person proved at
the address, a busy address - the same verdict for the scan on time, one that reads it late, and one that judges it
again hours or days later.

Example data only: contoso.com, documentation addresses, documentation AS numbers."""
from datetime import datetime, timedelta

import pytest

from conftest import T0, make_signin
from radar.alerts import AlertCenter
from radar.plugin_api import Severity
from radar.plugins.signin_threats import rules
from radar.plugins.signin_threats.overview import ongoing_attacks
from radar.plugins.signin_threats.rules import RuleContext
from radar.store import Store
from test_distributed_attack import campaign as rotating
from test_failed_background_kept import all_at_once, on_time, purge, scan
from test_signin_review import guess, staff
from test_slow_spray_got_in import HOTEL, OWN_PLACE, PASSWORD_ONLY
from test_slow_spray_looked_at_again import DAY1, SETTLED, ordinary, standing

PHONE = dict(client_app="Mobile Apps and Desktop clients", interactive=False, os="iOS 18", browser="")


def at(when, **kw):
    return make_signin((when - T0).total_seconds() / 60, **kw)


def proxies(people):
    """Nine accounts guessed from residential proxies within 13 minutes: one short of a campaign."""
    return [guess((DAY1 + timedelta(minutes=1.5 * n) - T0).total_seconds() / 60, who, 1 + n)
            for n, who in enumerate(people[:9])]


def judged_again_later(history, people, signins):
    """On time (one scan once the last wrong password settled), a scan 3 h later with nothing new (it purges), and one
    4 h after the campaign that reads an ordinary sign-in of an account it tried (the campaign is looked at again): the
    alerts a user ends up with - and what one scan reading it all late leaves."""
    center = AlertCenter(Store(":memory:"))
    first = max(s.created for s in signins) + SETTLED
    center.ingest("signin_threats", scan(history, signins, first).values(), now=first)
    timely = standing(center)
    quiet = first + timedelta(hours=3, minutes=10)
    center.ingest("signin_threats", scan(history, [], quiet).values(), now=quiet)
    later = ordinary(people[3], DAY1 + timedelta(hours=4))
    when = later.created + timedelta(minutes=1)
    center.ingest("signin_threats", scan(history, [later], when).values(), now=when)
    return timely, standing(center), all_at_once(len(people), signins + [later], when)


# ============================================================ slow spray: put right in the background
def test_a_wrong_password_put_right_in_the_background_stays_put_right_when_a_later_scan_looks(history):
    """The tenth account's phone on a new Wi-Fi: its mail app fails once in the background with the old password, the
    person types the new one and the app signs in from the same address ten minutes later - a wrong password put
    right, no guess. Nine accounts: no campaign - on time, four hours later when the background sign-in that put it
    right is long gone (its run of activity is not), and read late."""
    people = staff(history, 11)
    wifi = dict(ip="203.0.113.80", asn=64900, country="CA", city="Toronto")
    stale = at(DAY1 + timedelta(minutes=14), **people[9], **wifi, **PHONE, error_code=50126)
    fixed = at(DAY1 + timedelta(minutes=24), **people[9], **wifi, **PHONE)
    assert judged_again_later(history, people, proxies(people) + [stale, fixed]) == ({}, {}, {})


# ============================================================ slow spray: the person's own laptop on that network
def test_the_persons_laptop_on_that_network_in_the_background_keeps_a_wrong_password_from_there_its_own(history):
    """The tenth account's work laptop (its own device for days) signs in in the background from a hotel's network two
    hours before the person mistypes there by hand, from another address of that network: its own place, no guess.
    Nine accounts: no campaign - on time, four hours later and read late."""
    people = staff(history, 11)
    laptop = at(DAY1 - timedelta(hours=2), **people[9], **dict(HOTEL, ip="203.0.113.41"), device_id="lap10",
                client_app="Mobile Apps and Desktop clients", interactive=False)
    typo = at(DAY1 + timedelta(minutes=14), **people[9], **HOTEL, error_code=50126)
    assert judged_again_later(history, people, [laptop] + proxies(people) + [typo]) == ({}, {}, {})


# ============================================================ slow spray: a person proved at the address
def test_a_colleague_proved_at_the_hotel_by_a_background_sign_in_with_mfa_stays_proved(history):
    """Eight accounts guessed from residential proxies; two colleagues mistype at one hotel. user9's mail app signs in
    from there in the background with MFA (the person: no break-in), user10 signs in from there by hand with the
    password alone (its own typo put right, or a guess that worked: a sign-in to check). Scans every 10 minutes (they
    purge the background sign-ins of 3 hours: user9's is gone before the campaign counts, its run of activity is not)
    and one scan reading it late say the same: Medium, a sign-in to check - nobody "got in"."""
    people = staff(history, 11)
    attempts = [guess(90 * n, who, n) for n, who in enumerate(people[:8])]
    mfa_in_background = dict(auth_requirement="multiFactorAuthentication", auth_methods=["Previously satisfied"],
                             client_app="Mobile Apps and Desktop clients", interactive=False)
    hotel = [make_signin(300, **people[8], **HOTEL, error_code=50126),
             make_signin(420, **people[8], **HOTEL, **mfa_in_background),
             make_signin(310, **people[9], **HOTEL, error_code=50126),
             make_signin(430, **people[9], **HOTEL, **PASSWORD_ONLY)]
    signins = attempts + hotel
    until = max(s.created for s in signins) + timedelta(hours=1)
    timely = on_time(history, signins, until)
    assert timely == all_at_once(11, signins, until)
    [(title, _accounts, tried, got_in)] = timely.values()
    assert title.endswith(" - a sign-in to check") and got_in is None and tried == "10"
    rc = RuleContext.build([], history, {}, until)
    [f] = rules.slow_spray(rc)
    assert f.severity == Severity.MEDIUM and "user9@contoso.com (with MFA)" in f.fields[OWN_PLACE]


# ============================================================ password spray: a busy shared address
GATEWAY = dict(ip="203.0.113.50", asn=64950, country="CA", city="Toronto")


def spray_scan(history, new, now):
    """One scan at ``now`` that read ``new``: stored, password_spray run, purged as a scan purges (30 days, 3 hours)."""
    history.add(list(new))
    found = rules.password_spray(RuleContext.build(list(new), history, {}, now))
    purge(history, now)
    return found


@pytest.mark.parametrize("failed", [PHONE, dict(client_app="Browser", interactive=True)], ids=["background", "by_hand"])
def test_a_busy_shared_address_is_no_password_spray_when_a_later_scan_judges_its_day_again(history, failed):
    """A carrier's gateway many colleagues' phones sign in through: at 09:00 the mail apps of six of them fail in the
    background with an old password (the day after a password change), while 40 background sign-ins of twenty other
    colleagues succeed from it - a busy shared address, no spray (password_spray's own rule: mostly successful
    traffic). At 16:00 somebody signs in by hand from the gateway: the day of the address is judged again - still a
    busy address (the twenty colleagues' background sessions are still in the runs of activity), as read late in one
    scan. (by_hand: the six failures typed by hand - a hotel's conference room - the same.)"""
    base = datetime(2026, 11, 9, 9, 0).astimezone()   # 09:00 local: all of it on one local day
    failures = [make_signin(((base + timedelta(minutes=5 * n)) - T0).total_seconds() / 60, user_id=f"f{n}",
                            upn=f"phone{n}@contoso.com", error_code=50126, **GATEWAY, **failed) for n in range(6)]
    busy = [make_signin(((base + timedelta(minutes=1.5 * n)) - T0).total_seconds() / 60, user_id=f"b{n % 20}",
                        upn=f"busy{n % 20}@contoso.com", **GATEWAY, **PHONE) for n in range(40)]
    on_time_at = base + timedelta(minutes=70)
    assert spray_scan(history, failures + busy, on_time_at) == []
    for hour in range(1, 7):                                            # (the scans in between: nothing from it)
        assert spray_scan(history, [], on_time_at + timedelta(hours=hour)) == []
    by_hand = make_signin(((base + timedelta(hours=7)) - T0).total_seconds() / 60, user_id="b0",
                          upn="busy0@contoso.com", **GATEWAY)
    later = spray_scan(history, [by_hand], by_hand.created + timedelta(minutes=5))
    again = spray_scan(history, [], by_hand.created + timedelta(minutes=15))    # (read twice: nothing new)
    other = type(history)(":memory:")
    try:
        other.add(failures + busy + [by_hand], unjudged=True)
        late = rules.password_spray(RuleContext.build(other.pending()[1], other, {}, by_hand.created + timedelta(minutes=5)))
    finally:
        other.close()
    assert late == [] and later == [] and again == []


def test_a_spray_that_broke_in_names_the_account_whose_background_session_followed_it_whenever_judged(history):
    """Six accounts tried from one address within half an hour, then a background session of one of them from there
    (the attacker's token at work): a spray that got somebody in (90) - on time, and when a sign-in by hand from that
    address hours later judges the day again (the background sign-ins are gone; their run of activity is not)."""
    attacker = dict(ip="198.51.100.66", asn=64960, country="RO", city="Bucharest")
    base = datetime(2026, 11, 9, 9, 0).astimezone()
    failures = [make_signin(((base + timedelta(minutes=5 * n)) - T0).total_seconds() / 60, user_id=f"v{n}",
                            upn=f"victim{n}@contoso.com", error_code=50126, **attacker) for n in range(6)]
    token = [make_signin(((base + timedelta(minutes=40 + 5 * k)) - T0).total_seconds() / 60, user_id="v3",
                         upn="victim3@contoso.com", **attacker, **PHONE) for k in range(4)]
    first = spray_scan(history, failures + token, base + timedelta(minutes=70))
    assert [(f.score, f.fields["Successful sign-ins from IP"]) for f in first] == [(90, "victim3@contoso.com")]
    assert spray_scan(history, [], base + timedelta(hours=4)) == []         # (nothing new; it purges)
    later_sign_in = make_signin(((base + timedelta(hours=6)) - T0).total_seconds() / 60, user_id="x1",
                                upn="other@contoso.com", error_code=50126, **attacker)
    later = spray_scan(history, [later_sign_in], later_sign_in.created + timedelta(minutes=5))
    assert [(f.score, f.fields["Successful sign-ins from IP"]) for f in later] == [(90, "victim3@contoso.com")]


# ============================================================ rotating addresses against one account
HOME_U1 = dict(user_id="u1", upn="paula@contoso.com")


def test_wrong_passwords_from_the_network_the_persons_phone_signs_in_from_stay_its_own(history):
    """Seven wrong passwords from rotating addresses (one short of an attack), and two more in the background from the
    mobile network the person's phone signs in from meanwhile (its own: the phone with the old password). No attack -
    when judged on time, and when an ordinary sign-in of the account hours later judges the week again (the phone's
    background sign-in is gone, its run of activity is not)."""
    history.add([make_signin(-60 * 24 * 5 - i, **HOME_U1, ip="198.18.13.1", asn=65542, device_id="mac") for i in range(5)])
    attempts = rotating(n=7, start_minutes=-60 * 20)
    carrier = dict(asn=64531, country="AU", city="Perth", interactive=False,
                   client_app="Mobile Apps and Desktop clients")
    phone = make_signin(-60 * 18, **HOME_U1, ip="203.0.113.90", device_id="pixel", **carrier)
    stale = [make_signin(-60 * 18 + 5 + k, **HOME_U1, ip=f"203.0.113.{91 + k}", error_code=50126, **carrier)
             for k in range(2)]
    rows = attempts + [phone] + stale
    history.add(rows)
    now = T0 + timedelta(minutes=-60 * 2)
    assert rules.distributed_attack(RuleContext.build(rows, history, {}, now)) == []
    purge(history, now)
    home = make_signin(-30, **HOME_U1, ip="198.18.13.1", asn=65542, device_id="mac")
    history.add([home])
    later = T0
    purge(history, later)
    assert rules.distributed_attack(RuleContext.build([home], history, {}, later)) == []


# ============================================================ the attacks page
def test_the_attacks_page_counts_no_wrong_password_from_where_the_persons_phone_signs_in_hours_later_either(history):
    """Ten background wrong passwords of an account's phone (an old password) from its mobile network, while the phone
    signs in from there as well: not an attack on the account - the page says so when opened then and four hours later
    (the phone's background sign-in is gone, its run of activity is not)."""
    who = dict(user_id="u7", upn="kim@contoso.com")
    history.add([make_signin(-60 * 24 * 20 - i, **who, ip="198.51.100.70", asn=65537, country="CA", device_id="lap")
                 for i in range(5)])
    carrier = dict(asn=64530, country="CA", city="Toronto", device_id="pixel", interactive=False,
                   client_app="Mobile Apps and Desktop clients")
    rows = [make_signin(-60, **who, ip="203.0.113.70", **carrier)] + [
        make_signin(-55 + 5 * k, **who, ip=f"203.0.113.{70 + k % 2}", error_code=50126, **carrier) for k in range(10)]
    history.add(rows)
    assert not [a for a in ongoing_attacks(RuleContext.build([], history, {}, T0)).accounts if a.user_id == "u7"]
    later = T0 + timedelta(hours=4)
    purge(history, later)
    assert not [a for a in ongoing_attacks(RuleContext.build([], history, {}, later)).accounts if a.user_id == "u7"]
