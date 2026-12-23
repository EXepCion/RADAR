"""Background activity from a new country, and the sign-in by hand there that takes its place, as the user ends up
seeing them - each scan's findings stored in an alert store as the app stores them. The background alert is raised by
the scan that reads the background sign-ins; a sign-in by hand from that country within the hour after the first of
them, read by a later scan, gets new_country's alert, which takes the place of the background one (Finding.supersedes:
the store merges it into it). The user ends with one reminder, the New country one - the same as when one scan reads
both, or when the sign-in by hand is listed late. Only the way there differs: the background alert was told first.
Outside the hour both alerts stand. Example data only."""
from datetime import timedelta

import pytest

from conftest import T0, make_signin
from radar.alerts import ACTIVE, DISMISSED, MERGED_KEY_FIELD, MUTED, SNOOZED, AlertCenter
from radar.plugin_api import Severity
from radar.plugins.signin_threats import rules
from radar.plugins.signin_threats.history import SignInHistory
from radar.plugins.signin_threats.rules import RuleContext
from radar.store import Store
from test_country_handover import BY_HAND_THERE, PHONE_THERE
from test_signin_review import person

ALICE = dict(user_id="u1", upn="user1@contoso.com")
BG, KEY = "country-bg|u1|BR", "country|u1|BR"
# what Entra ID Protection says of a token in use from a malicious address: the background alert comes out High
STOLEN = dict(risk_events=["anomalousToken", "maliciousIPAddress"])


class Radar:
    """A sign-in history with ten days of alice's own sign-ins, and an alert store. A scan stores what it read, runs the
    two country rules on it and stores their findings in one delivery, as the app does."""

    def __init__(self, risky=False):
        self.history = SignInHistory(":memory:")
        person(self.history, 1)
        self.center = AlertCenter(Store(":memory:"))
        self.told: list[str] = []          # what the store announced, scan after scan
        self.risky = risky                 # Entra's risky sign-ins judged too, and folded as the plug-in folds them

    def scan(self, new, minutes):
        now = T0 + timedelta(minutes=minutes)
        self.history.add(list(new))
        rc = RuleContext.build(list(new), self.history, {}, now)
        found = rules.new_country(rc) + rules.new_country_background(rc)
        if self.risky:
            found = rules.fold_same_signin(found + rules.risky_signin(rc))
        self.told += [a.key for a in self.center.ingest("signin_threats", found, now=now)]
        return self

    def alert(self, key):
        return {a.key: a for a in self.center.recent(500)}.get(key)


@pytest.fixture
def radar():
    made = []

    def new(**kw):
        made.append(Radar(**kw))
        return made[-1]

    yield new
    for r in made:
        r.history.close()


def background(minutes, n=3, **kw):
    """``n`` background sign-ins of alice's phone in Sao Paulo, a minute apart."""
    return [make_signin(minutes + i, **ALICE, **{**PHONE_THERE, **kw}) for i in range(n)]


def by_hand(minutes, **kw):
    return make_signin(minutes, **ALICE, **{**BY_HAND_THERE, **kw})


def seen(r):
    """The reminders the user has (in the reminders or snoozed - not merged, not dismissed), each as the user sees it."""
    return {a.key: (a.status, a.severity, a.score, a.title, a.summary, a.fields, a.factors, a.occurred_at,
                    sorted(e["Sign-in ID"] for e in a.evidence))
            for a in r.center.recent(500) if a.status in (ACTIVE, SNOOZED)}


def merged_into(r, key):
    a = r.alert(key)
    return a.fields.get(MERGED_KEY_FIELD) if a.status == MUTED else None


# ============================================================ one scan, two scans, listed late: one reminder
def test_background_first_and_by_hand_20_minutes_later_ends_as_when_one_scan_reads_both(radar):
    bg, hand = background(0), by_hand(20)
    one = radar().scan(bg + [hand], 30)
    two = radar().scan(bg, 10).scan([hand], 30)
    assert list(seen(one)) == [KEY] and seen(two) == seen(one)
    assert one.told == [KEY] and two.told == [BG, KEY]         # the way there: the background alert was told first
    assert merged_into(two, BG) == KEY                          # ... and is merged into the New country one
    assert two.alert(BG).fields["Merged into"] == two.alert(KEY).title


def test_a_sign_in_by_hand_there_listed_late_ends_the_same(radar):
    """The sign-in by hand ten minutes BEFORE the background activity, listed 50 minutes late."""
    bg, hand = background(0), by_hand(-10)
    one = radar().scan(bg + [hand], 40)
    late = radar().scan(bg, 10).scan([hand], 40)
    assert list(seen(one)) == [KEY] and seen(late) == seen(one)
    assert late.told == [BG, KEY] and merged_into(late, BG) == KEY


def test_later_scans_leave_the_merge_as_it_is_and_tell_nothing_again(radar):
    """More background sign-ins from there, a scan that reads nothing new, another sign-in by hand there: the
    background alert stays merged, nothing is told again - on both ways the same."""
    bg, hand = background(0), by_hand(20)
    one = radar().scan(bg + [hand], 30)
    two = radar().scan(bg, 10).scan([hand], 30)
    more, again = background(45), by_hand(70)
    for r in (one, two):
        r.scan(more, 55).scan([], 120).scan([again], 130)
    assert one.told == [KEY] and two.told == [BG, KEY]
    assert merged_into(two, BG) == KEY and one.alert(BG) is None
    assert list(seen(one)) == [KEY] and seen(two) == seen(one)


# ============================================================ after the hour: both stand, as before
def test_a_sign_in_by_hand_there_after_the_hour_leaves_both_alerts_standing(radar):
    bg, hand = background(0), by_hand(75)
    one = radar().scan(bg + [hand], 85)
    two = radar().scan(bg, 10).scan([hand], 85)
    assert sorted(seen(one)) == [BG, KEY] and seen(two) == seen(one)
    assert two.told == [BG, KEY] and merged_into(two, BG) is None


# ============================================================ what the user did with the background alert meanwhile
def test_a_background_alert_dismissed_before_the_hand_over_stays_dismissed(radar):
    """Dismissed, it is left as it is - not merged, not back: the user has the New country alert, told as new."""
    bg, hand = background(0), by_hand(20)
    one = radar().scan(bg + [hand], 30)
    two = radar().scan(bg, 10)
    two.center.dismiss([two.alert(BG).id])
    two.scan([hand], 30)
    assert two.told == [BG, KEY]
    assert two.alert(BG).status == DISMISSED and MERGED_KEY_FIELD not in two.alert(BG).fields
    assert seen(two) == seen(one) and list(seen(two)) == [KEY]


def test_a_background_alert_snoozed_before_the_hand_over_is_merged_and_does_not_wake(radar):
    """Snoozed, it is merged into the New country alert like an open one - it does not come back when its snooze ends."""
    bg, hand = background(0), by_hand(20)
    one = radar().scan(bg + [hand], 30)
    two = radar().scan(bg, 10)
    two.center.snooze([two.alert(BG).id], 60, now=T0 + timedelta(minutes=15))
    two.scan([hand], 30)
    assert two.told == [BG, KEY] and merged_into(two, BG) == KEY
    assert two.center.wake_due_snoozes(T0 + timedelta(hours=3)) == 0
    assert seen(two) == seen(one) and list(seen(two)) == [KEY]


# ============================================================ a background alert told High
def test_a_high_background_alert_is_merged_into_the_new_country_alert_as_one_scan_hands_it_over(radar):
    """The background sign-ins come with Entra's "anomalous token" and "malicious IP address": the background alert is
    High when the scan that reads them tells it. The sign-in by hand there 20 minutes later is new_country's; one scan
    reading both hands the background activity over to it (the hand-over does not ask how the background activity is
    rated) - and so the High alert told before is merged into the New country alert, which has its own rating. The
    merged alert keeps its High level in the store (nothing is lowered); the reminder the user is left with is the New
    country one, as one scan leaves it."""
    bg, hand = background(0, **STOLEN), by_hand(20)
    one = radar().scan(bg + [hand], 30)
    two = radar().scan(bg, 10)
    assert two.alert(BG).severity == Severity.HIGH and two.told == [BG]
    two.scan([hand], 30)
    assert two.told == [BG, KEY] and merged_into(two, BG) == KEY
    assert two.alert(BG).severity == Severity.HIGH                         # its own level: kept
    assert seen(two) == seen(one) and list(seen(one)) == [KEY]
    assert two.alert(KEY).severity < Severity.HIGH                         # the New country alert's own rating


# ============================================================ the sign-in by hand is Entra's risky sign-in as well
def test_a_risky_sign_in_by_hand_there_takes_the_place_of_the_background_alert_too(radar):
    """The sign-in by hand there is rated risky by Entra too: it is one alert, the risky sign-in's, which says it is the
    first from the new country (rules.fold_same_signin) - and which takes the place of what the New country alert would
    have taken the place of: the background alert a scan told before."""
    bg, hand = background(0), by_hand(20, risk_during="medium", risk_state="atRisk", risk_events=["unfamiliarFeatures"])
    risky = f"risky|u1|{rules._day(hand.created)}"
    one = radar(risky=True).scan(bg + [hand], 30)
    two = radar(risky=True).scan(bg, 10).scan([hand], 30)
    assert list(seen(one)) == [risky] and seen(two) == seen(one)
    assert "New country" in one.alert(risky).fields
    assert two.told == [BG, risky] and merged_into(two, BG) == risky
