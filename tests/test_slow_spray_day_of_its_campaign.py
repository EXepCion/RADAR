"""A slow spray's campaign on the day it became one: every attempt that follows on that day is its own - whichever
attempt the window that made it a campaign began with, also one a whole window before. Past midnight it goes on only
while its attempts keep coming at the pace that still makes one; after a pause of a window it ends on its own day too:
nothing before such a pause is part of what follows it. The same whether scans read the attempts as they came or one
scan read them all late.

Example data only: contoso.com, documentation addresses, documentation AS numbers."""
from datetime import datetime, timedelta

from conftest import T0
from radar.alerts import AlertCenter
from radar.plugins.signin_threats import rules
from radar.plugins.signin_threats.history import SignInHistory
from radar.plugins.signin_threats.rules import RuleContext
from radar.store import Store
from test_failed_background_kept import purge
from test_signin_review import guess, read_late, staff
from test_slow_spray_looked_at_again import key, ordinary, standing

MONDAY = datetime(2026, 11, 9, 5, 0).astimezone()        # Monday 05:00 local
TUESDAY = MONDAY + timedelta(days=1)                      # Tuesday 05:00 local


def attempts_at(people, times, ip=1):
    """One wrong password of each account at its time, each from an address and network of its own."""
    return [guess((t - T0).total_seconds() / 60, who, ip + n) for n, (who, t) in enumerate(zip(people, times))]


def on_time(history, signins, until, settings=None, extra=()):
    """A scan every 10 minutes from the first sign-in to ``until`` (and at each of ``extra``), each reading what came
    since the one before, as the plug-in runs them: stored, judged, its findings stored as the app stores them, the line
    up to where it judged the wrong passwords settled kept and the history purged."""
    center, signins = AlertCenter(Store(":memory:")), sorted(signins, key=lambda s: s.created)
    times, now = [], signins[0].created
    while now < until:
        now += timedelta(minutes=10)
        times.append(now)
    read = 0
    for now in sorted(set(times) | set(extra)):
        new = [s for s in signins[read:] if s.created <= now]
        read += len(new)
        history.add(new)
        center.ingest("signin_threats", rules.slow_spray(RuleContext.build(new, history, settings or {}, now)), now=now)
        history.set_spray_settled(now - rules.TYPO_PUT_RIGHT[1])
        purge(history, now)
    return standing(center)


def all_at_once(staff_size, signins, now, settings=None):
    """The same sign-ins on a history of the same staff, read late in one scan at ``now`` (the PC was off)."""
    other = SignInHistory(":memory:")
    try:
        staff(other, staff_size)
        center = AlertCenter(Store(":memory:"))
        center.ingest("signin_threats", rules.slow_spray(RuleContext.build(read_late(other, signins), other,
                                                                           settings or {}, now)), now=now)
        return standing(center)
    finally:
        other.close()


def test_what_follows_on_the_day_a_campaign_became_one_is_its_own_whatever_its_window_began_with(history):
    """One wrong password on Monday at 05:00, eight more accounts from Monday 20:00 hourly, the tenth account on Tuesday
    at 05:00 - exactly 24 hours after the first: ten accounts within the window, a campaign of Tuesday. Five more
    accounts follow on Tuesday morning, 06:00 to 07:20: they are the campaign's - Tuesday's alert names all fifteen,
    within the 27 hours they took. On time and read late alike (was: the campaign ended where it became one - its
    first attempt a whole window before -, the five began anew and, too few for a campaign, were named nowhere)."""
    people = staff(history, 16)
    times = ([MONDAY] + [MONDAY + timedelta(hours=15 + n) for n in range(8)] + [TUESDAY]
             + [TUESDAY + timedelta(hours=1, minutes=20 * n) for n in range(5)])
    attempts = attempts_at(people[:15], times)
    until = attempts[-1].created + timedelta(hours=1)
    timely = on_time(history, attempts, until)
    assert timely == all_at_once(16, attempts, until)
    [(title, accounts, tried, _got_in)] = timely.values()
    assert list(timely) == [key(TUESDAY)] and "15 accounts" in title and tried == "15"
    assert all(p["upn"] in accounts for p in people[:15])


def test_its_alert_says_the_hours_the_campaign_took(history):
    """What the alert says of the campaign above: fifteen accounts, fifteen attempts within the 27 hours from its first
    to its last attempt (more than the window: on its day the campaign went on after the window that made it)."""
    people = staff(history, 15)
    times = ([MONDAY] + [MONDAY + timedelta(hours=15 + n) for n in range(8)] + [TUESDAY]
             + [TUESDAY + timedelta(hours=1, minutes=20 * n) for n in range(5)])
    attempts = attempts_at(people, times)
    found = {f.key: f for f in rules.slow_spray(RuleContext.build(read_late(history, attempts), history, {},
                                                                  attempts[-1].created + timedelta(hours=1)))}
    [lead] = [text for _p, text in found[key(TUESDAY)].factors if " got a wrong password " in text]
    assert lead.startswith("15 accounts got a wrong password across the organisation") and lead.endswith(
        ": 15 attempts from 15 addresses on 15 networks within 27 h")


def test_a_pause_of_a_window_ends_a_campaign_on_its_own_day_too(history):
    """With a window of 6 hours: ten accounts on Tuesday from 01:00 to 02:30 - a campaign of Tuesday. Then a pause of
    more than the window; five accounts on Tuesday evening from 20:00, five more after midnight: ten within six hours,
    a campaign of Wednesday. The evening's five are Wednesday's, not Tuesday's - a pass that begins after the pause (a
    scan on Wednesday afternoon that reads a sign-in of an account they tried) finds the same as one that begins
    before it: Tuesday's alert names the first ten, Wednesday's the other ten, on time and read late alike."""
    settings = {"slow_spray": {"window_hours": 6}}
    people = staff(history, 21)
    night = TUESDAY - timedelta(hours=4)                                                   # Tuesday 01:00 local
    times = ([night + timedelta(minutes=10 * n) for n in range(10)]
             + [night + timedelta(hours=19, minutes=20 * n) for n in range(5)]             # Tuesday 20:00 - 21:20
             + [night + timedelta(hours=23, minutes=10 + 15 * n) for n in range(5)])       # Wednesday 00:10 - 01:10
    attempts = attempts_at(people[:20], times)
    later = ordinary(people[12], night + timedelta(hours=36))                             # Wednesday 13:00 local
    until = attempts[-1].created + timedelta(hours=1)
    timely = on_time(history, attempts + [later], until, settings, extra=[later.created + timedelta(minutes=1)])
    assert timely == all_at_once(21, attempts + [later], later.created + timedelta(minutes=1), settings)
    tuesday, wednesday = key(night), key(night + timedelta(days=1))
    assert sorted(timely) == sorted([tuesday, wednesday])
    assert "10 accounts" in timely[tuesday][0] and timely[tuesday][2] == "10"
    assert "10 accounts" in timely[wednesday][0] and timely[wednesday][2] == "10"
    assert not any(p["upn"] in timely[tuesday][1] for p in people[10:20])
