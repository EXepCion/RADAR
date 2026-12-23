"""Background activity from a new country is new_country's to report - one alert, not two - when the person signs in
by hand from there about when it is seen and new_country raises its alert for that sign-in, or when that sign-in is on
an office network there (the person is there). Not when new_country does not judge it - too few sign-ins by hand for
it, the rule switched off - and not for a sign-in by hand days later that a backlog brings along: on time the
background activity was judged long before that. The same for a device at home again too soon after its time abroad.

The background alert is raised by the scan that reads the background sign-ins (it does not wait for the hour). A
sign-in by hand there within that hour, read by a later scan, gets new_country's alert, which takes the place of the
background one (Finding.supersedes): the store merges it - one reminder (tests/test_country_handover_reminders.py)."""
from datetime import datetime, timedelta

from conftest import T0, make_signin
from radar.plugin_api import Severity
from radar.plugins.signin_threats import rules
from radar.plugins.signin_threats.history import SignInHistory
from radar.plugins.signin_threats.rules import RuleContext
from test_registrations import ABROAD, HOME, PHONE, travelled
from test_signin_review import person, read_late

TUESDAY = datetime(2026, 11, 10, 18, 0).astimezone()
SATURDAY = datetime(2026, 11, 14, 11, 0).astimezone()
MONDAY = datetime(2026, 11, 16, 9, 0).astimezone()        # RADAR was off since Tuesday morning
# a phone the account never used, in the background in Sao Paulo - and a sign-in by hand there in a browser
PHONE_THERE = dict(country="BR", city="Sao Paulo", ip="203.0.113.5", asn=64510, lat=-23.55, lon=-46.63, interactive=False,
                   device_id="phone-new", device_name="iPhone 16", os="Ios", browser="Mobile Safari",
                   trust_type="Azure AD registered", app="Microsoft Teams")
BY_HAND_THERE = dict(country="BR", city="Sao Paulo", ip="203.0.113.6", asn=64510, lat=-23.55, lon=-46.63,
                     os="Windows10", browser="Chrome 140.0")
OFFICE_THERE = {"trusted_ips": {"203.0.113.128/25": "Sao Paulo office"}}
NOT_NEW_COUNTRY = {"new_country_background"}               # every rule but new_country (switched off)


def at(when, **kw):
    return make_signin((when - T0).total_seconds() / 60, **kw)


def background(when, who, n=3):
    return [at(when + timedelta(minutes=i), **who, **PHONE_THERE) for i in range(n)]


def by_hand(when, who, **kw):
    return at(when, **who, **{**BY_HAND_THERE, **kw})


def mostly_background(history):
    """An account seen mostly through its phone in the background: enough for the background rule (5 sign-ins), too
    few sign-ins by hand for new_country (2 of 5)."""
    who = dict(user_id="u3", upn="carol@contoso.com")
    history.add([make_signin(-60 * 24 * d, **who, ip="198.51.100.30", asn=65536, interactive=d <= 2) for d in range(1, 9)])
    return who


def on_time(history, signins, settings=None, **kw):
    """The scan ten minutes after them, that reads them (stored now)."""
    history.add(signins)
    return RuleContext.build(signins, history, settings or {}, max(s.created for s in signins) + timedelta(minutes=10), **kw)


def late(history, signins, settings=None, **kw):
    return RuleContext.build(read_late(history, signins), history, settings or {}, MONDAY, **kw)


def both(rc):
    """(the background rule's keys, new_country's keys)"""
    return sorted(f.key for f in rules.new_country_background(rc)), sorted(f.key for f in rules.new_country(rc))


# ============================================================ the time: about when the background activity is seen
def test_background_activity_on_tuesday_and_a_sign_in_by_hand_there_on_saturday_read_on_monday_are_two_alerts(history):
    alice = person(history, 1)
    tuesday = background(TUESDAY, alice)
    rc = late(history, tuesday + [by_hand(SATURDAY, alice)])
    # on time Tuesday's background activity had its alert that day (nobody had signed in by hand there yet), and
    # Saturday's sign-in by hand was new_country's (was: handed over to it, Tuesday's left without an alert)
    assert both(rc) == (["country-bg|u1|BR"], ["country|u1|BR"])
    f = rules.new_country_background(rc)[0]
    assert f.occurred_at == tuesday[0].created and f.severity >= Severity.LOW


def test_a_sign_in_by_hand_there_about_when_the_background_activity_is_seen_is_one_alert_new_countrys(history):
    alice = person(history, 1)
    rows = background(T0, alice) + [by_hand(T0 + timedelta(minutes=5), alice)]
    assert both(on_time(history, rows)) == ([], ["country|u1|BR"])                        # as before


def test_so_it_is_when_that_is_read_days_later(history):
    alice, bob = person(history, 1), person(history, 2)
    rows = background(TUESDAY, alice) + [by_hand(TUESDAY + timedelta(minutes=40), alice)]     # minutes after
    rows += [by_hand(TUESDAY - timedelta(minutes=30), bob)] + background(TUESDAY, bob)        # ... and before
    assert both(late(history, rows)) == ([], ["country|u1|BR", "country|u2|BR"])


# ============================================================ raised at once - a sign-in by hand read later takes its place
BG_KEY, KEY = "country-bg|u1|BR", "country|u1|BR"


def test_background_activity_from_a_new_country_is_raised_by_the_scan_that_reads_it(history):
    alice = person(history, 1)
    assert both(on_time(history, background(T0, alice))) == ([BG_KEY], [])      # was: only once its hour was over


def test_a_sign_in_by_hand_there_within_the_hour_read_by_a_later_scan_takes_the_background_alerts_place(history):
    alice = person(history, 1)
    assert both(on_time(history, background(T0, alice))) == ([BG_KEY], [])       # the scan at 12:12 raised it
    rc = on_time(history, [by_hand(T0 + timedelta(minutes=20), alice)])          # the scan at 12:30
    assert rules.new_country_background(rc) == []
    [f] = rules.new_country(rc)
    assert f.key == KEY and f.supersedes == [BG_KEY]
    # more background sign-ins from there afterwards: handed over - the background alert is not raised again
    assert both(on_time(history, background(T0 + timedelta(minutes=40), alice))) == ([], [])


def test_so_it_is_for_a_sign_in_by_hand_there_listed_after_the_background_activity(history):
    alice = person(history, 1)
    assert both(on_time(history, background(T0, alice))) == ([BG_KEY], [])
    before = by_hand(T0 - timedelta(minutes=10), alice)                           # listed 50 minutes late
    history.add([before])
    rc = RuleContext.build([before], history, {}, T0 + timedelta(minutes=40))
    assert rules.new_country_background(rc) == []
    assert [(f.key, f.supersedes) for f in rules.new_country(rc)] == [(KEY, [BG_KEY])]


def test_one_scan_that_reads_both_says_the_same_new_country_alert(history):
    alice = person(history, 1)
    on_time(history, background(T0, alice))
    [later] = rules.new_country(on_time(history, [by_hand(T0 + timedelta(minutes=20), alice)]))
    other = SignInHistory(":memory:")                       # the same sign-ins, read by one scan
    try:
        person(other, 1)
        rc = on_time(other, background(T0, alice) + [by_hand(T0 + timedelta(minutes=20), alice)])
        assert rules.new_country_background(rc) == []
        [one] = rules.new_country(rc)
    finally:
        other.close()
    assert [(f.title, f.severity, f.score, f.summary, f.fields, f.supersedes) for f in (later, one)] == [
        (one.title, one.severity, one.score, one.summary, one.fields, [BG_KEY])] * 2


def test_a_sign_in_by_hand_there_after_the_hour_takes_no_place(history):
    alice, bob = person(history, 1), person(history, 2)
    for who, minutes, takes in ((alice, 55, True), (bob, 65, False)):
        bg_key = f"country-bg|{who['user_id']}|BR"
        assert both(on_time(history, background(T0, who))) == ([bg_key], [])
        [f] = rules.new_country(on_time(history, [by_hand(T0 + timedelta(minutes=minutes), who)]))
        assert f.supersedes == ([bg_key] if takes else []), minutes       # after the hour: both alerts stand


def test_limit_a_sign_in_on_an_office_network_there_read_later_leaves_the_background_alert_standing(history):
    """LIMIT, pinned (as in 1.0.15): an office sign-in there is no alert of new_country's that could take the place of
    the background alert a scan raised before it was read - it stands. One scan reading both raises neither."""
    alice = person(history, 1)
    assert both(on_time(history, background(T0, alice), OFFICE_THERE)) == ([BG_KEY], [])
    office = by_hand(T0 + timedelta(minutes=5), alice, ip="203.0.113.130")
    assert both(on_time(history, [office], OFFICE_THERE)) == ([], [])


# ============================================================ new_country does not judge it: no hand-over
def test_too_few_sign_ins_by_hand_for_new_country_leave_the_background_alert_standing(history):
    carol = mostly_background(history)
    rows = background(T0, carol) + [by_hand(T0 + timedelta(minutes=5), carol)]
    # new_country knows too little about the account; the background rule enough (was: handed over to nobody)
    assert both(on_time(history, rows)) == (["country-bg|u3|BR"], [])


def test_with_new_country_switched_off_the_background_alert_is_raised(history):
    alice = person(history, 1)
    rc = on_time(history, background(T0, alice) + [by_hand(T0 + timedelta(minutes=5), alice)],
                 enabled_rules=NOT_NEW_COUNTRY)
    assert [f.key for f in rules.new_country_background(rc)] == ["country-bg|u1|BR"]   # was: handed over to a rule that is off


def test_a_country_not_on_the_allowed_list_is_new_countrys_alert_however_little_is_known(history):
    carol = mostly_background(history)
    rows = background(T0, carol) + [by_hand(T0 + timedelta(minutes=5), carol)]
    assert both(on_time(history, rows, {"new_country": {"allowed_countries": ["CA"]}})) == ([], ["country|u3|BR"])


def test_new_country_judging_background_sign_ins_itself_is_one_alert(history):
    alice = person(history, 1)
    rc = on_time(history, background(T0, alice), {"new_country": {"include_non_interactive": True}})
    assert both(rc) == ([], ["country|u1|BR"])                       # was: both rules, about the same sign-ins
    # (switched off, the background rule raises its own)
    rc.enabled_rules = frozenset(NOT_NEW_COUNTRY)
    assert [f.key for f in rules.new_country_background(rc)] == ["country-bg|u1|BR"]


# ============================================================ an office there: the person is there
def test_a_sign_in_by_hand_on_an_office_network_there_at_the_time_raises_neither(history):
    alice, bob = person(history, 1), person(history, 2)
    office = by_hand(T0 + timedelta(minutes=5), alice, ip="203.0.113.130")
    assert both(on_time(history, background(T0, alice) + [office], OFFICE_THERE)) == ([], [])   # as before
    # days later it says nothing about Tuesday's background activity
    rows = background(TUESDAY, bob) + [by_hand(SATURDAY, bob, ip="203.0.113.130")]
    assert both(late(history, rows, OFFICE_THERE)) == (["country-bg|u2|BR"], [])


# ============================================================ a device at home again too soon
LATER = T0 + timedelta(days=3)


def test_at_home_again_too_soon_is_raised_although_the_person_signs_in_by_hand_there_days_later(history):
    logged = travelled(history)                         # Monday (T0): its phone in Sao Paulo - judged to have travelled
    at_home = make_signin(30, **HOME, **PHONE, interactive=False)        # half an hour later at home
    days_later = make_signin(2 * 24 * 60, **ABROAD, os="Windows10", browser="Chrome 140.0")     # by hand there
    out = rules.new_country_background(RuleContext.build(read_late(history, [at_home, days_later]), history, {}, LATER))
    assert [f.key for f in out] == [logged.key] and out[0].severity == Severity.LOW    # was: handed over to new_country


def test_at_home_again_too_soon_with_a_sign_in_by_hand_there_at_the_time_is_new_countrys(history):
    travelled(history)
    there = make_signin(20, **ABROAD, os="Windows10", browser="Chrome 140.0")      # by hand there, minutes before
    at_home = make_signin(30, **HOME, **PHONE, interactive=False)
    history.add([there, at_home])
    rc = RuleContext.build([there, at_home], history, {}, T0 + timedelta(minutes=40))
    assert rules.new_country_background(rc) == [] and len(rules.new_country(rc)) == 1         # as before
    # with new_country switched off nobody would report it
    rc = RuleContext.build([there, at_home], history, {}, T0 + timedelta(minutes=40), enabled_rules=NOT_NEW_COUNTRY)
    assert [f.fields["Country"] for f in rules.new_country_background(rc)] == ["BR"]
