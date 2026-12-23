"""When "Correct password used, sign-in not completed" is judged: once settle_minutes (15 by default) have passed since
the attempt - as fast as 1.0.15 (by design). A completion
from the same place up to 30 minutes after the attempt (rules.COMPLETED_AFTER) still clears it when the scan that
judges it has read it; the day's alert is made from the whole day.

LIMIT, pinned: a completion between minute 15 and 30, read after a scan raised the alert, leaves that alert standing -
RADAR never takes an alert back. No later scan counts the attempt again: it is left out of what a later scan says of the
day, and it makes nothing worse. Example data only."""
from datetime import datetime, timedelta

from conftest import T0, make_signin
from radar.alerts import ACTIVE, AlertCenter
from radar.plugins.signin_threats import rules
from radar.plugins.signin_threats.rules import RuleContext
from radar.store import Store
from test_signin_review import person

NOON = datetime(2026, 11, 10, 12, 0).astimezone()        # Tuesday noon local: what follows is the same local day
MOSCOW = dict(country="RU", city="Moscow", ip="203.0.113.66", asn=64566)
LAGOS = dict(country="NG", city="Lagos", ip="203.0.113.67", asn=64567)
ATTACKER = dict(os="Linux", browser="Firefox 140.0")


def at(minutes, **kw):
    return make_signin((NOON - T0).total_seconds() / 60 + minutes, **kw)


def stopped(minutes, who, place=MOSCOW):
    return at(minutes, **who, **place, **ATTACKER, error_code=50074, failure_reason="Strong Authentication is required.",
              auth_methods=["Password"], password_ok=True)


def completed(minutes, who, place=MOSCOW):
    return at(minutes, **who, **place, **ATTACKER)


def scan(history, new, minutes, settings=None):
    """A scan ``minutes`` after noon that read ``new`` (stored now): what password_not_completed finds."""
    history.add(list(new))
    return rules.password_not_completed(RuleContext.build(list(new), history, settings or {},
                                                          NOON + timedelta(minutes=minutes)))


def key(s):
    return f"pwok|{s.user_id}|{rules._day(s.created)}"


def ids(f):
    return sorted(r["Sign-in ID"] for r in f.evidence)


# ============================================================ 15 minutes, as before
def test_a_stopped_right_password_is_judged_15_minutes_after_the_attempt(history):
    alice = person(history, 1)
    attempt = stopped(0, alice)
    assert scan(history, [attempt], 14) == []                         # it may still be completed
    assert [f.key for f in scan(history, [], 16)] == [key(attempt)]   # was: only after 30 minutes


def test_settle_minutes_decides_when_it_is_judged_shorter_and_longer(history):
    alice = person(history, 1)
    attempt = stopped(0, alice)
    history.add([attempt])
    shorter, longer = ({"password_not_completed": {"settle_minutes": m}} for m in (5, 20))
    assert [f.key for f in scan(history, [], 6, shorter)] == [key(attempt)]        # was: 30 minutes all the same
    assert scan(history, [], 16, longer) == []
    assert [f.key for f in scan(history, [], 21, longer)] == [key(attempt)]


def test_completed_within_the_15_minutes_it_is_never_raised(history):
    alice = person(history, 1)
    assert scan(history, [stopped(0, alice)], 5) == []
    assert scan(history, [completed(10, alice)], 16) == []
    assert scan(history, [], 45) == []


# ============================================================ LIMIT: completed between minute 15 and 30
def test_limit_completed_after_a_scan_raised_it_the_alert_stands_and_the_attempt_counts_no_more(history):
    """Noon: alice's right password stopped from Moscow. The scan at 12:16 raises the alert (judged after 15 minutes).
    She completes the sign-in from there at 12:20: the scan that reads it finds nothing for her day - the completed
    attempt is no longer judged -, and the alert she was told stays as it was (RADAR never takes an alert back). At 14:00
    her right password is stopped from Lagos: the day's alert is made from the day's attempts that were not completed -
    the one from Lagos alone, not the one from Moscow."""
    alice = person(history, 1)
    center = AlertCenter(Store(":memory:"))
    attempt = stopped(0, alice)
    first = scan(history, [attempt], 16)
    told = center.ingest("signin_threats", first, now=NOON + timedelta(minutes=16))
    assert [a.key for a in told] == [key(attempt)] and ids(first[0]) == [attempt.id]
    stored = {a.key: a for a in center.recent()}[key(attempt)]

    # completed 20 minutes after the attempt, read by the next scan: nothing - the alert stands, as it was told
    again = scan(history, [completed(20, alice)], 26)
    assert again == []
    assert center.ingest("signin_threats", again, now=NOON + timedelta(minutes=26)) == []
    for minutes in (36, 50, 90):                                       # nor any later scan
        assert scan(history, [], minutes) == []
    standing = {a.key: a for a in center.recent()}[key(attempt)]
    assert (standing.status, standing.severity, standing.score, standing.summary) == (
        ACTIVE, stored.severity, stored.score, stored.summary)

    # a second attempt that day, from Lagos: the day's alert counts it alone
    later = stopped(120, alice, LAGOS)
    assert rules._day(later.created) == rules._day(attempt.created)
    third = scan(history, [later], 136)
    assert [f.key for f in third] == [key(attempt)] and ids(third[0]) == [later.id]
    assert third[0].summary.startswith("1 sign-in attempt for user1@contoso.com from Lagos, NG ")
    assert third[0].fields["IP addresses"] == LAGOS["ip"]
    # stored: not told again (rated as it was), its level kept; rated as high as before, it says what the new finding
    # says (Lagos, one attempt) - the store keeps the evidence it had (the completed attempt's row stays beside the new
    # one) and the alert's time (the completed attempt's): it adds, it never takes away
    assert third[0].severity == stored.severity and third[0].score == stored.score
    assert center.ingest("signin_threats", third, now=NOON + timedelta(minutes=136)) == []
    now = {a.key: a for a in center.recent()}[key(attempt)]
    assert (now.status, now.severity, now.score, now.summary, now.fields["IP addresses"]) == (
        ACTIVE, stored.severity, stored.score, third[0].summary, LAGOS["ip"])
    assert sorted(r["Sign-in ID"] for r in now.evidence) == sorted([attempt.id, later.id])
    assert now.occurred_at == attempt.created
