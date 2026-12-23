"""A slow password spray looked at again - by a later scan that reads something of an account it tried, an hour or a
day after the campaign, or after days with the PC off: the alert says what it said. What it says does not depend on
how the same sign-ins fell across scans, nor on when a later scan looks at it again - only something new that bears on
it (a wrong password read late, a success from its addresses, a proof of the person) changes it.

Each test runs the rule as scans do: the sign-ins a scan reads are stored and handed to it as new, the clock is the
scan's. Example data only: contoso.com, documentation addresses, documentation AS numbers."""
from datetime import datetime, timedelta

from conftest import T0, make_signin
from radar.alerts import MERGED_KEY_FIELD, AlertCenter
from radar.plugins.signin_threats import rules
from radar.plugins.signin_threats.history import SignInHistory
from radar.plugins.signin_threats.rules import RuleContext
from radar.store import Store
from test_signin_review import HOME, guess, read_late, staff

DAY1 = datetime(2026, 11, 10, 1, 22).astimezone()     # Tuesday 01:22 local: the campaign begins
SETTLED = timedelta(minutes=35)                        # a wrong password counts once it can no longer be put right


def at(when, **kw):
    return make_signin((when - T0).total_seconds() / 60, **kw)


def campaign(people, first=DAY1, every=1.5, ip=1):
    """One wrong password for each account, ``every`` minutes apart, each from an address and network of its own."""
    return [guess((first + timedelta(minutes=every * n) - T0).total_seconds() / 60, who, ip + n)
            for n, who in enumerate(people)]


def ordinary(who, when):
    """The person at home on the work laptop: nothing a campaign has to do with - but an account it tried."""
    n = int(who["user_id"][1:])
    return at(when, **who, ip=f"198.51.100.{10 + n}", device_id=f"lap{n}", **HOME)


def scan(history, new, now, settings=None):
    """One scan at ``now`` that read ``new`` (stored now): its slow-spray alerts by key."""
    history.add(list(new))
    return {f.key: f for f in rules.slow_spray(RuleContext.build(list(new), history, settings or {}, now))}


def said(f):
    """What an alert says - everything a user sees of it."""
    return dict(title=f.title, summary=f.summary, score=f.score, severity=str(f.severity), factors=list(f.factors),
                fields=dict(f.fields), evidence=sorted(r["Sign-in ID"] for r in f.evidence), subjects=list(f.subjects),
                occurred_at=f.occurred_at, supersedes=sorted(f.supersedes))


def key(day):
    return f"slowspray|tenant|{rules._day(day)}"


# ============================================================ a day later
def test_a_campaign_looked_at_again_a_day_later_says_what_it_said(history):
    """29 accounts within 45 minutes, one of them got in from the address another account's wrong password came from.
    A scan 24 h and 4 minutes after the first attempt reads an ordinary sign-in of an account the campaign tried: the
    alert keeps its 29 accounts, 29 attempts and "Got in" (was: rewritten with the attempts before "now - 24 h" cut
    off - 25 accounts - and without "Got in", whose tie was among them)."""
    people = staff(history, 30)
    attempts = campaign(people[:29])
    got_in = at(DAY1 + timedelta(minutes=50), **people[28], ip="192.0.2.2", asn=64602, country="US", city="Ashburn")
    first = scan(history, attempts + [got_in], attempts[-1].created + SETTLED)
    assert list(first) == [key(DAY1)]
    told = said(first[key(DAY1)])
    assert told["fields"]["Failed attempts"] == "29" and "29 accounts" in told["title"]
    assert told["fields"]["Got in"] == "user29@contoso.com"
    later = ordinary(people[10], DAY1 + timedelta(hours=24, minutes=4))
    again = scan(history, [later], later.created + timedelta(minutes=1))
    assert {k: said(f) for k, f in again.items()} == {key(DAY1): told}


# ============================================================ what the account used: the same answer for every scan
def test_an_address_the_account_began_to_use_within_the_window_counts_whenever_a_scan_looks(history):
    """user11 has signed in from a hotel since the evening before (20 hours before its wrong password from there): an
    address it began to use within the window before the wrong password is no address of its own - the wrong password
    counts, with the ten of the campaign: 11 accounts. A scan four hours later (an ordinary sign-in of an account the
    campaign tried) and one that reads a sign-in listed late say the same (was: 11, then 10 - the hotel taken for an
    address it used "before the scan's window" -, then 11 again)."""
    people = staff(history, 12)
    hotel = dict(ip="203.0.113.60", asn=64510, country="US", city="Boston")
    typo = at(DAY1 + timedelta(minutes=16), **people[10], **hotel, error_code=50126)
    history.add([at(typo.created - timedelta(hours=20), **people[10], **hotel)])     # the evening before, no device
    first = scan(history, campaign(people[:10]) + [typo], typo.created + SETTLED)
    assert list(first) == [key(DAY1)] and "11 accounts" in first[key(DAY1)].title
    told = said(first[key(DAY1)])
    later = ordinary(people[0], typo.created + timedelta(hours=4, minutes=5))
    again = scan(history, [later], later.created + timedelta(minutes=1))
    listed_late = ordinary(people[1], DAY1 - timedelta(minutes=30))
    third = scan(history, [listed_late], later.created + timedelta(minutes=11))
    assert [{k: said(f) for k, f in out.items()} for out in (again, third)] == [{key(DAY1): told}] * 2


# ============================================================ the next day
def test_a_few_wrong_passwords_the_next_morning_make_no_second_alert_of_the_campaign(history):
    """The campaign on Tuesday night; on Wednesday shortly after midnight three wrong passwords of other accounts from
    foreign addresses (a few typos on the road: no campaign). Scans read each as it comes and one more at 01:26: no
    alert for Wednesday, and Tuesday's says what it said (was: a second alert, keyed Wednesday, with the campaign's
    accounts counted again)."""
    people = staff(history, 32)
    attempts = campaign(people[:29])
    told = said(scan(history, attempts, attempts[-1].created + SETTLED)[key(DAY1)])
    wednesday = DAY1 + timedelta(days=1) - timedelta(minutes=52)                          # 00:30 local
    strays = campaign(people[29:], first=wednesday, every=10, ip=100)
    keys = {}
    for s in strays:
        keys.update({k: said(f) for k, f in scan(history, [s], s.created + SETTLED).items()})
    later = ordinary(people[3], DAY1 + timedelta(days=1, minutes=3))
    keys.update({k: said(f) for k, f in scan(history, [later], later.created + timedelta(minutes=1)).items()})
    assert keys == {key(DAY1): told}


# ============================================================ after days with the PC off
def test_after_days_off_yesterdays_campaign_is_not_counted_into_todays(history):
    """One campaign on Monday night (29 accounts), another on Tuesday shortly after midnight (30 other accounts), less
    than 24 h apart. RADAR was off and reads both on Tuesday morning: Monday's alert says 29 accounts, Tuesday's 30 -
    as scans on time would have said them (was: one alert, keyed Tuesday, "59 accounts"). A scan on Wednesday that
    reads an ordinary sign-in of an account both tried says the same (was: Tuesday's rewritten to 30)."""
    people = staff(history, 59)
    monday = campaign(people[:29], first=DAY1 - timedelta(days=1))
    tuesday = campaign(people[29:], first=DAY1 - timedelta(minutes=52), ip=100)           # 00:30 local
    backlog = RuleContext.build(read_late(history, monday + tuesday), history, {}, DAY1 + timedelta(hours=2))
    found = {f.key: said(f) for f in rules.slow_spray(backlog)}
    assert sorted(found) == sorted([key(monday[0].created), key(tuesday[0].created)])
    assert found[key(monday[0].created)]["fields"]["Failed attempts"] == "29"
    assert found[key(tuesday[0].created)]["fields"]["Failed attempts"] == "30"
    later = ordinary(people[30], tuesday[0].created + timedelta(hours=23, minutes=55))
    again = {k: said(f) for k, f in scan(history, [later], later.created + timedelta(minutes=1)).items()}
    assert again == {k: v for k, v in found.items() if k in again} and key(tuesday[0].created) in again


# ============================================================ on time or read late: the alerts a user ends up with
EVENING = datetime(2026, 11, 9, 20, 0).astimezone()   # Monday 20:00 local


def standing(center):
    """The slow-spray alerts a user sees, by key, and what each says (one merged into another is part of that one)."""
    return {a.key: (a.title, a.fields.get("Accounts"), a.fields.get("Failed attempts"), a.fields.get("Got in"))
            for a in center.recent(500) if a.rule_id == "slow_spray" and MERGED_KEY_FIELD not in a.fields}


def on_time(history, signins, until):
    """A scan every 10 minutes from the first sign-in to ``until``, each reading what came since the one before; its
    findings stored as the app stores them."""
    center, signins = AlertCenter(Store(":memory:")), sorted(signins, key=lambda s: s.created)
    now, read = signins[0].created, 0
    while now < until:
        now += timedelta(minutes=10)
        new = [s for s in signins[read:] if s.created <= now]
        read += len(new)
        center.ingest("signin_threats", scan(history, new, now).values(), now=now)
    return standing(center)


def all_at_once(staff_size, signins, now):
    """The same sign-ins on a history of the same staff, read late in one scan at ``now`` (the PC was off)."""
    other = SignInHistory(":memory:")
    try:
        staff(other, staff_size)
        center = AlertCenter(Store(":memory:"))
        center.ingest("signin_threats", rules.slow_spray(RuleContext.build(read_late(other, signins), other, {}, now)),
                      now=now)
        return standing(center)
    finally:
        other.close()


def test_a_campaign_over_midnight_is_one_alert_on_time_and_read_late(history):
    """30 accounts, one every 25 minutes from Monday 20:00 to Tuesday 08:05: one campaign - one alert, of Monday (the
    day it became one), with all 30 accounts; whether scans read it as it came or one scan read it all late, and with an
    ordinary sign-in of an account it tried read a day later (was: read on time, Monday's alert and a second one of
    Tuesday that counted Monday's accounts again)."""
    people = staff(history, 31)
    attempts = campaign(people[:30], first=EVENING, every=25)
    later = ordinary(people[5], EVENING + timedelta(days=1, minutes=10))
    until = later.created + timedelta(minutes=20)
    timely = on_time(history, attempts + [later], until)
    assert timely == all_at_once(31, attempts + [later], until)
    [(title, _accounts, tried, _got_in)] = timely.values()
    assert list(timely) == [key(EVENING)] and "30 accounts" in title and tried == "30"


def test_a_networks_campaign_a_campaign_across_the_tenant_takes_in_ends_merged_into_it(history):
    """Monday evening six accounts from one network nobody here signs in from: a campaign of that network. Tuesday
    morning six more accounts from residential proxies - within 24 h of Monday's, twelve accounts: a campaign across the
    tenant, which takes Monday's attempts in. On time the network's alert came first and is merged into the tenant's;
    read late there is the tenant's alone - the user sees the same either way."""
    people = staff(history, 13)
    network = [guess((EVENING + timedelta(minutes=20 * n) - T0).total_seconds() / 60, who, 100 + n,
                     ip=f"203.0.113.{100 + n}", asn=64511) for n, who in enumerate(people[:6])]
    proxies = campaign(people[6:12], first=EVENING + timedelta(hours=12), every=10)       # Tuesday 08:00
    until = proxies[-1].created + timedelta(hours=1)
    timely = on_time(history, network + proxies, until)
    assert timely == all_at_once(13, network + proxies, until)
    [(title, _accounts, tried, _got_in)] = timely.values()
    assert list(timely) == [key(proxies[0].created)] and "12 accounts" in title and tried == "12"


def test_limit_a_pause_over_midnight_longer_than_the_pace_of_a_campaign_ends_it(history):
    """LIMIT, pinned: a campaign goes on past midnight only while its attempts come at the pace that still makes one
    (10 accounts in 24 h: one every 2.4 h). Eleven accounts on Monday evening, then a pause of three hours, then five
    more accounts after 02:20 on Tuesday: Monday's alert names the eleven; the five are a campaign of Tuesday alone -
    too few, named nowhere. The same on time and read late (the release before named them: read late in one alert with
    all sixteen, on time in a second alert of Tuesday that counted Monday's eleven again)."""
    people = staff(history, 17)
    monday = campaign(people[:11], first=EVENING, every=20)                                 # till 23:20
    tuesday = campaign(people[11:16], first=monday[-1].created + timedelta(hours=3), every=20, ip=100)
    until = tuesday[-1].created + timedelta(hours=1)
    timely = on_time(history, monday + tuesday, until)
    assert timely == all_at_once(17, monday + tuesday, until)
    [(title, accounts, tried, _got_in)] = timely.values()
    assert list(timely) == [key(EVENING)] and "11 accounts" in title and tried == "11"
    assert not any(p["upn"] in accounts for p in people[11:16])
