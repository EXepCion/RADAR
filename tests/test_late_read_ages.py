"""What a scan reads late (RADAR was off over the weekend) is judged by the time it happened, not by the time it is
read: a device that was at home again too soon after its time abroad, the countries and the application servers of the
30 days before background activity abroad, and how old an account was when its MFA was changed."""
from datetime import timedelta

import pytest

from radar.plugin_api import Severity
from radar.plugins.signin_threats import rules
from radar.plugins.signin_threats.accounts import AccountDirectory, AccountInfo
from radar.plugins.signin_threats.models import AccountChange
from radar.plugins.signin_threats.rules import RuleContext

from conftest import T0, make_signin
from test_registrations import ABROAD, HOME, PHONE, travelled
from test_signin_review import person, read_late

HOURS = 60
DAYS = 24 * HOURS
LATER = T0 + timedelta(days=3, hours=10)      # Friday's travel is read again on Monday


# ============================================================ a device that was at home again too soon
def test_a_device_at_home_again_too_soon_is_raised_when_that_is_read_days_later(history):
    logged = travelled(history)                                            # Friday: it travelled - logged
    history.add([make_signin(9.5 * HOURS, **ABROAD, **PHONE, interactive=False)])      # still abroad that night
    at_home = make_signin(10 * HOURS, **HOME, **PHONE, interactive=False)               # half an hour later at home
    out = rules.new_country_background(RuleContext.build(read_late(history, [at_home]), history, {}, LATER))
    assert len(out) == 1 and out[0].key == logged.key and out[0].severity == Severity.LOW   # was nothing
    assert any("at home again" in t and "Sao Paulo" in t for _p, t in out[0].factors)


def test_a_device_at_home_again_too_soon_is_raised_when_its_last_hours_abroad_are_read_with_it(history):
    logged = travelled(history)
    late = read_late(history, [make_signin(9.5 * HOURS, **ABROAD, **PHONE, interactive=False),
                               make_signin(10 * HOURS, **HOME, **PHONE, interactive=False)])
    out = rules.new_country_background(RuleContext.build(late, history, {}, LATER))
    assert len(out) == 1 and out[0].key == logged.key and out[0].severity == Severity.LOW   # was nothing


def test_a_device_at_home_again_after_the_watch_raises_nothing_however_late_it_is_read(history):
    travelled(history)
    late = [make_signin(49.5 * HOURS, **ABROAD, **PHONE, interactive=False),
            make_signin(50 * HOURS, **HOME, **PHONE, interactive=False)]   # 50 h after its first sign-in abroad
    pending = read_late(history, late)
    assert rules.new_country_background(RuleContext.build(pending, history, {}, LATER)) == []
    longer = {"new_country_background": {"watch_hours": 72}}               # (what keeps it quiet is the watch)
    assert len(rules.new_country_background(RuleContext.build(pending, history, longer, LATER))) == 1


@pytest.mark.parametrize("hours, raised", [(47, True), (49, False)])
def test_the_watch_of_48_hours_counts_from_the_first_sign_in_abroad(history, hours, raised):
    # at home again half an hour after its last sign-in abroad: 47 hours after its first one abroad it is raised, 49
    # hours after it the device is watched no more (the default watch_hours: 48)
    logged = travelled(history)
    abroad = make_signin((hours - 0.5) * HOURS, **ABROAD, **PHONE, interactive=False)
    at_home = make_signin(hours * HOURS, **HOME, **PHONE, interactive=False)
    history.add([abroad, at_home])
    now = T0 + timedelta(hours=hours, minutes=10)
    out = rules.new_country_background(RuleContext.build([at_home], history, {}, now))
    assert [f.key for f in out] == ([logged.key] if raised else [])
    longer = {"new_country_background": {"watch_hours": 72}}               # (what keeps the 49th quiet is the watch)
    assert [f.key for f in rules.new_country_background(RuleContext.build([at_home], history, longer, now))] == [logged.key]


# ============================================================ the 30 days before background activity abroad
ELSEWHERE_TOO = dict(country="AR", city="Buenos Aires", ip="203.0.113.6", asn=64530, lat=-34.6, lon=-58.38)


def test_a_country_the_account_was_active_in_four_weeks_before_is_known_however_late_it_is_read(history):
    person(history, 1)
    # four weeks before, its phone was in Brazil in the background: the records are gone after hours, the run of
    # activity they made stays for the 30 days
    history.add([make_signin(-28 * DAYS + 10 * i, **ABROAD, **PHONE, interactive=False) for i in range(3)])
    history.purge(T0 - timedelta(days=60), T0 - timedelta(days=10))
    pending = read_late(history, [make_signin(0, **ABROAD, **PHONE, interactive=False)])
    assert rules.new_country_background(RuleContext.build(pending, history, {}, T0 + timedelta(minutes=10))) == []
    # read five days late: the 30 days before the sign-in, not before the scan (was: a new country)
    assert rules.new_country_background(RuleContext.build(pending, history, {}, T0 + timedelta(days=5))) == []


def test_a_second_country_read_late_is_judged_with_what_the_account_did_up_to_then(history):
    alice = dict(user_id="u1", upn="alice@contoso.com")
    history.add([make_signin(-d * DAYS, **alice, **HOME) for d in (1, 2, 3)])   # a new account: three sign-ins
    tuesday = [make_signin(DAYS + i, **alice, **ABROAD, **PHONE, interactive=False) for i in range(3)]
    week = [make_signin(DAYS + 12 * HOURS * d, **alice, **HOME) for d in range(1, 6)]      # at home, by hand
    friday = [make_signin(4 * DAYS + i, **alice, **ELSEWHERE_TOO, **PHONE, interactive=False) for i in range(3)]
    out = rules.new_country_background(RuleContext.build(read_late(history, tuesday + week + friday), history, {},
                                                         T0 + timedelta(days=7)))
    # Tuesday's Brazil: too little known about the account yet, as on time; Friday's Argentina: judged with the
    # week at home before it (was: with what was known before Tuesday - too little, so nothing)
    assert [f.key for f in out] == ["country-bg|u1|AR"]


CLOUD = {"scoring": {"extra_asns": {"64600": ["Example Cloud", "cloud"]}, "lookup_asn_names": False}}


def connector(who, minute):
    return make_signin(minute, **who, ip="203.0.113.200", asn=64600, country="US", city="Ashburn", interactive=False,
                       app="Example Connector", app_id="app-connector", app_owner_tenant="tenant-of-the-vendor")


def test_an_applications_own_server_of_four_weeks_before_is_its_server_however_late_it_is_read(history):
    people = [person(history, i) for i in range(1, 5)]
    history.add([connector(who, -28 * DAYS) for who in people[:3]])          # it signed in for three of them then
    pending = read_late(history, [connector(people[3], 0)])
    on_time = rules.new_country_background(RuleContext.build(pending, history, CLOUD, T0 + timedelta(minutes=10)))
    late = rules.new_country_background(RuleContext.build(pending, history, CLOUD, T0 + timedelta(days=5)))
    assert on_time[0].severity == Severity.INFO and any("the application's own server" in r for _, r in on_time[0].factors)
    assert late[0].severity == Severity.INFO and late[0].score == on_time[0].score             # was: Low


# ============================================================ how old the account was when its MFA was changed
MYSIGNINS = "19db86c3-b2b9-44cc-b339-36da233a3be2"
USER = dict(user_id="u1", upn="alice@contoso.com")
LAPTOP = dict(device_id="dev-lap-1", device_name="LAPTOP-1", trust_type="Azure AD joined", compliant=True,
              os="Windows10", browser="Edge 140.0")


def new_hire(history, days_old):
    """An account created ``days_old`` days before T0, signing in from home on its laptop since; at T0 it registers
    the Authenticator there."""
    created = T0 - timedelta(days=days_old, hours=3)
    history.add([make_signin(-24 * HOURS * d - 2 * HOURS, **USER, **HOME, **LAPTOP) for d in range(days_old)])
    history.add([make_signin(-1, **USER, **HOME, **LAPTOP, app_id=MYSIGNINS)])
    history.add_changes([AccountChange(id="chg-1", created=T0, user_id="u1", upn="alice@contoso.com",
                                       kind="method_added", detail="User registered security info (Authenticator app)",
                                       actor="alice@contoso.com", app_id=MYSIGNINS)])
    return AccountDirectory({"u1": AccountInfo(user_id="u1", upn="alice@contoso.com",
                                               created=created.strftime("%Y-%m-%dT%H:%M:%SZ"))})


def judged(history, accounts, now):
    rc = RuleContext.build([], history, {}, now, accounts=accounts)
    rc.changes_read_from = T0 - timedelta(hours=1)                          # the scan read the audit log from then
    return rules.mfa_change(rc)


def onboarding(f):
    return next(((p, r) for p, r in f.factors if r.startswith("New account")), None)


def test_a_change_on_the_second_day_of_a_new_account_read_a_week_later_is_onboarding(history):
    accounts = new_hire(history, 2)
    out = judged(history, accounts, T0 + timedelta(days=7))                # read on the account's ninth day
    assert len(out) == 1
    points, why = onboarding(out[0])                                       # was none: 9 days old by then
    assert points == -20 and why.startswith("New account (2 days old")
    assert judged(history, accounts, T0 + timedelta(hours=1))[0].score == out[0].score   # as when read at once


def test_a_change_on_the_ninth_day_of_an_account_is_no_onboarding(history):
    accounts = new_hire(history, 9)
    assert onboarding(judged(history, accounts, T0 + timedelta(hours=1))[0]) is None
    assert onboarding(judged(history, accounts, T0 + timedelta(days=3))[0]) is None
