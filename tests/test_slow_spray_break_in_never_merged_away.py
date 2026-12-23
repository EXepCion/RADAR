"""A slow spray's break-in is never merged away: a campaign across the tenant that takes in a network's campaign (one
network nobody here signs in from - its attempts in the tenant's window) takes in all of it, the break-in from its
addresses too: its alert says "Got in", is rated for it, and names the network's alert among those it takes the place
of. On time - the network's alert told first and merged into the tenant's - and read late in one scan the user ends up
with the same alert; a network's campaign no campaign across the tenant takes in stays an alert of its own.

Example data only: contoso.com, documentation addresses, documentation AS numbers."""
from datetime import datetime, timedelta

from conftest import T0, make_signin
from radar.alerts import AlertCenter
from radar.plugin_api import Severity
from radar.plugins.signin_threats import rules
from radar.plugins.signin_threats.history import SignInHistory
from radar.plugins.signin_threats.rules import RuleContext
from radar.store import Store
from test_signin_review import guess, read_late, staff
from test_slow_spray_looked_at_again import scan, standing

TUESDAY = datetime(2026, 11, 10, 1, 0).astimezone()     # 01:00 local
NETWORK = 64511                                          # one network nobody here signs in from
SMALL = {"slow_spray": {"window_hours": 2, "min_accounts": 10, "network_min_accounts": 5}}


def minute(when):
    return (when - T0).total_seconds() / 60


def from_network(when, who, n):
    return guess(minute(when), who, 100 + n, ip=f"203.0.113.{100 + n}", asn=NETWORK)


def on_time(staff_size, signins, until, settings=None):
    """On a history of the staff: a scan every 10 minutes, each reading what came since the one before; its findings
    stored as the app stores them. (alerts as the user sees them, the findings of every scan)"""
    history = SignInHistory(":memory:")
    try:
        staff(history, staff_size)
        center, signins = AlertCenter(Store(":memory:")), sorted(signins, key=lambda s: s.created)
        now, read = signins[0].created, 0
        while now < until:
            now += timedelta(minutes=10)
            new = [s for s in signins[read:] if s.created <= now]
            read += len(new)
            center.ingest("signin_threats", scan(history, new, now, settings).values(), now=now)
        return standing(center)
    finally:
        history.close()


def read_late_alerts(staff_size, signins, now, settings=None):
    """On a history of the staff: one scan at ``now`` that reads it all (the PC was off) - its findings, and the alerts
    as the user sees them."""
    history = SignInHistory(":memory:")
    try:
        staff(history, staff_size)
        center = AlertCenter(Store(":memory:"))
        found = rules.slow_spray(RuleContext.build(read_late(history, signins), history, settings or {}, now))
        center.ingest("signin_threats", found, now=now)
        return {f.key: f for f in found}, standing(center)
    finally:
        history.close()


def network_and_break_in(people):
    """Tuesday 01:00-08:00: six accounts guessed from addresses of one network nobody here signs in from; user1 got
    past the password from its address at 03:00 (a High alert of that network, "an account got past the password")."""
    hours = (0, 1.5, 3, 4.5, 6, 7)
    network = [from_network(TUESDAY + timedelta(hours=h), who, n) for n, (h, who) in enumerate(zip(hours, people[:6]))]
    return network + [make_signin(minute(TUESDAY + timedelta(hours=2)), **people[0], ip="203.0.113.100", asn=NETWORK,
                                  country="US", city="Ashburn")]


def world(history):
    """The network's campaign and its break-in on Tuesday; Wednesday 05:00-05:24 nine other accounts from residential
    proxies - with Tuesday's last two network attempts within 24 h, eleven accounts: a campaign across the tenant of
    Wednesday, which takes the network's campaign in."""
    people = staff(history, 16)
    wednesday = TUESDAY + timedelta(days=1, hours=4)
    proxies = [guess(minute(wednesday + timedelta(minutes=3 * n)), who, 1 + n) for n, who in enumerate(people[6:15])]
    return people, network_and_break_in(people) + proxies


def test_the_break_in_of_a_networks_campaign_is_said_when_read_late(history):
    """RADAR read Tuesday and Wednesday morning in one scan (the PC was off): Wednesday's campaign across the tenant
    takes Tuesday's network campaign in - and says that user1 got past the password from its address, rated High."""
    _people, signins = world(history)
    now = max(s.created for s in signins) + timedelta(minutes=40)
    found, told = read_late_alerts(16, signins, now)
    assert any("user1@contoso.com" in (got or "") for _t, _a, _n, got in told.values()), told
    tenant = found[f"slowspray|tenant|{rules._day(TUESDAY + timedelta(days=1))}"]
    assert list(found) == [tenant.key]
    assert tenant.fields["Got in"] == "user1@contoso.com" and tenant.severity == Severity.HIGH
    assert "15 accounts" in tenant.title and tenant.fields["Failed attempts"] == "15"
    assert tenant.supersedes == [f"slowspray|AS{NETWORK}|{rules._day(TUESDAY)}"]


def test_the_break_in_of_a_networks_campaign_is_still_said_on_time(history):
    """The same read on time in 10-minute scans: the network's High alert is told on Tuesday - and on Wednesday merged
    into the tenant's alert, which says it: the same alert as read late."""
    _people, signins = world(history)
    until = max(s.created for s in signins) + timedelta(minutes=40)
    told = on_time(16, signins, until)
    assert any("user1@contoso.com" in (got or "") for _t, _a, _n, got in told.values()), told
    assert told == read_late_alerts(16, signins, until)[1]


def test_a_networks_campaign_no_campaign_across_the_tenant_takes_in_stays_its_own_alert(history):
    """Tuesday's network campaign with user1's break-in; the residential proxies come on Thursday, more than a day after
    its last attempt: two alerts - the network's, High with "Got in", and Thursday's campaign across the tenant. The
    same on time."""
    people = staff(history, 16)
    thursday = TUESDAY + timedelta(days=2, hours=4)
    proxies = [guess(minute(thursday + timedelta(minutes=3 * n)), who, 1 + n) for n, who in enumerate(people[6:16])]
    signins = network_and_break_in(people) + proxies
    now = max(s.created for s in signins) + timedelta(minutes=40)
    found, told = read_late_alerts(16, signins, now)
    network_key = f"slowspray|AS{NETWORK}|{rules._day(TUESDAY)}"
    assert sorted(told) == sorted([network_key, f"slowspray|tenant|{rules._day(thursday)}"])
    assert told[network_key][3] == "user1@contoso.com" and found[network_key].severity == Severity.HIGH
    assert all(f.supersedes == [] for f in found.values())
    assert on_time(16, signins, now) == told


def test_a_networks_second_campaign_after_the_first_was_taken_in_is_an_alert_of_its_own(history):
    """Window 2 h, 10 accounts, 5 from one network: at 01:00 five accounts from the network (its campaign), at 01:50
    five more from residential proxies - ten within 2 h: a campaign across the tenant that takes the network's in. At
    10:00 the network guesses five other accounts: a campaign of its own again - not part of the tenant's alert (its
    key tells it apart from the alert merged into that one). The same on time and read late."""
    people = staff(history, 16)
    first = [from_network(TUESDAY + timedelta(minutes=10 * n), who, n) for n, who in enumerate(people[:5])]
    proxies = [guess(minute(TUESDAY + timedelta(minutes=50 + 10 * n)), who, 1 + n) for n, who in enumerate(people[5:10])]
    second = [from_network(TUESDAY + timedelta(hours=9, minutes=10 * n), who, 10 + n)
              for n, who in enumerate(people[10:15])]
    signins = first + proxies + second
    now = max(s.created for s in signins) + timedelta(minutes=40)
    found, told = read_late_alerts(16, signins, now, SMALL)
    day = rules._day(TUESDAY)
    assert sorted(found) == sorted([f"slowspray|tenant|{day}", f"slowspray|AS{NETWORK}-2|{day}"])
    assert found[f"slowspray|tenant|{day}"].supersedes == [f"slowspray|AS{NETWORK}|{day}"]
    assert "10 accounts" in found[f"slowspray|tenant|{day}"].title
    assert "5 accounts" in found[f"slowspray|AS{NETWORK}-2|{day}"].title
    assert on_time(16, signins, now, SMALL) == told
