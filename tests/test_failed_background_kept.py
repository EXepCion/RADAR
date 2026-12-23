"""Background sign-ins (an app signing in for the person) that failed at the password are kept as long as the sign-ins
by hand (retention_days), and the slow password spray counts them again - so what one scan counted is still there when
a later scan looks at the campaign again. Every other background sign-in still goes after
non_interactive_retention_hours (3); the line from which on the history holds EVERY background sign-in
(background_from, which the re-run after an update asks) does not move for the failures kept.

Each scan here stores what it read, runs the rule with the scan's clock and purges as a scan does (plugin._scan).
Example data only: contoso.com, documentation addresses, documentation AS numbers."""
from dataclasses import replace
from datetime import datetime, timedelta

from conftest import T0, make_signin
from radar.alerts import AlertCenter
from radar.plugins.signin_threats import rules
from radar.plugins.signin_threats.history import SignInHistory
from radar.plugins.signin_threats.plugin import SignInThreatsPlugin
from radar.plugins.signin_threats.rules import RuleContext
from radar.store import Store
from test_signin_review import guess, read_late, staff
from test_slow_spray_looked_at_again import DAY1, EVENING, SETTLED, key, ordinary, said, standing

WRONG = (50126, 50053, 50056)                     # a wrong password, the account locked by them, no password at all
OTHERS = (0, 50034, 50057, 50055, 50074, 500121, 70044, 50173)


def purge(history, now):
    """What a scan does last (plugin._scan): the history's own limit (30 days), the background sign-ins of 3 hours."""
    history.purge(now - timedelta(days=30), now - timedelta(hours=3), unknown_from=now)


def scan(history, new, now, settings=None):
    """One scan at ``now`` that read ``new``: stored, judged (slow spray), purged. Its alerts by key."""
    history.add(list(new))
    found = {f.key: f for f in rules.slow_spray(RuleContext.build(list(new), history, settings or {}, now))}
    purge(history, now)
    return found


def campaign(people, first=DAY1, every=1.5, ip=1, by_hand=()):
    """One wrong password for each account, ``every`` minutes apart, each from an address and network of its own - in
    the background (an app signing in for the person: Entra logs no address of the person's own then), but for the
    accounts whose place in ``people`` is in ``by_hand``."""
    return [guess((first + timedelta(minutes=every * n) - T0).total_seconds() / 60, who, ip + n, interactive=n in by_hand,
                  client_app="Browser" if n in by_hand else "Mobile Apps and Desktop clients")
            for n, who in enumerate(people)]


def on_time(history, signins, until):
    """A scan every 10 minutes from the first sign-in to ``until``, each reading what came since the one before and
    purging as a scan does; its findings stored as the app stores them."""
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


# ============================================================ what the purge keeps
def test_the_purge_keeps_background_wrong_passwords_as_long_as_sign_ins_by_hand(history):
    """Of the background sign-ins older than 3 hours only the wrong passwords stay (50126, 50053, 50056) - until the
    history's own limit, 30 days, as the sign-ins by hand. Everything else in the background goes after 3 hours: a
    success, an unknown or disabled account, an expired (right) password, one stopped after the password."""
    now = T0 + timedelta(days=40)
    rows = []
    for tag, age in (("5h", timedelta(hours=5)), ("29d", timedelta(days=29)), ("31d", timedelta(days=31))):
        for code in WRONG + OTHERS:
            for hand in (True, False):
                rows.append(make_signin((now - age - T0).total_seconds() / 60, id=f"{tag}-{code}-{'h' if hand else 'b'}",
                                        error_code=code, interactive=hand))
    history.add(rows)
    purge(history, now)
    left = {s.id for s in history.query()}
    assert left == ({f"{tag}-{code}-h" for tag in ("5h", "29d") for code in WRONG + OTHERS}
                    | {f"{tag}-{code}-b" for tag in ("5h", "29d") for code in WRONG})


def test_where_background_sign_ins_are_kept_longer_the_wrong_passwords_among_them_are_too(history):
    """non_interactive_retention_hours set beyond retention_days (here 40 days against 30): a background wrong password
    goes with the background sign-ins, not earlier - the later of the two lines."""
    now = T0 + timedelta(days=60)
    history.add([make_signin((now - timedelta(days=d) - T0).total_seconds() / 60, id=f"{d}-{tag}", error_code=code,
                             interactive=hand)
                 for d in (35, 41) for tag, code, hand in (("hand", 50126, True), ("wrong", 50126, False),
                                                           ("ok", 0, False))])
    history.purge(now - timedelta(days=30), now - timedelta(days=40), unknown_from=now)
    assert {s.id for s in history.query()} == {"35-wrong", "35-ok"}


def test_kept_failures_do_not_move_the_line_of_every_background_sign_in(history):
    """background_from says from when on the history holds EVERY background sign-in it read: wrong passwords kept for a
    month do not move it back, and the re-run after an update (it judges only where the history holds the background
    sign-ins as far back as the others) still finds it incomplete with the default settings."""
    now = T0 + timedelta(days=40)
    history.add([make_signin((now - timedelta(days=d) - T0).total_seconds() / 60, id=f"w{d}", error_code=50126,
                             interactive=False) for d in (1, 10, 29)])
    history.add([make_signin((now - timedelta(days=d) - T0).total_seconds() / 60, id=f"h{d}") for d in (1, 10, 29)])
    purge(history, now - timedelta(hours=5))
    purge(history, now)
    assert {s.id for s in history.query(interactive_only=False) if not s.interactive} == {"w1", "w10", "w29"}
    assert history.background_from() == now - timedelta(hours=3)
    assert history.kept_from() == now - timedelta(days=30)
    whole, why = SignInThreatsPlugin._holds_everything(history)
    assert not whole and "in full only from" in why


# ============================================================ the slow spray counts them, whenever a scan looks
def test_a_slow_spray_of_background_wrong_passwords_is_found_and_says_the_same_4_and_24_hours_later(history):
    """Twelve accounts, each one wrong password in the background from an address of its own, within 17 minutes: a
    campaign (was: nothing - only wrong passwords by hand counted). A scan four hours later and one a day later (each
    reads an ordinary sign-in of an account the campaign tried) say exactly what the scan on time said: the background
    sign-ins are still there (was: gone after 3 hours)."""
    people = staff(history, 13)
    attempts = campaign(people[:12])
    first = scan(history, attempts, attempts[-1].created + SETTLED)
    assert list(first) == [key(DAY1)]
    told = said(first[key(DAY1)])
    assert told["fields"]["Failed attempts"] == "12" and "12 accounts" in told["title"]
    for n, hours in ((3, 4), (7, 24)):
        later = ordinary(people[n], attempts[0].created + timedelta(hours=hours, minutes=5))
        again = scan(history, [later], later.created + timedelta(minutes=1))
        assert {k: said(f) for k, f in again.items()} == {key(DAY1): told}, hours


def test_on_time_in_10_minute_scans_and_read_late_in_one_scan_say_the_same(history):
    """Twelve accounts, one every 25 minutes in the background from Monday 20:00 on - over midnight -, and an ordinary
    sign-in of an account it tried a day later: scans every 10 minutes (each purging) end with the alert one scan
    reading it all late ends with - one alert, of Monday, twelve accounts."""
    people = staff(history, 13)
    attempts = campaign(people[:12], first=EVENING, every=25)
    later = ordinary(people[5], EVENING + timedelta(days=1, minutes=10))
    until = later.created + timedelta(minutes=20)
    timely = on_time(history, attempts + [later], until)
    assert timely == all_at_once(13, attempts + [later], until)
    [(title, _accounts, tried, _got_in)] = timely.values()
    assert list(timely) == [key(EVENING)] and "12 accounts" in title and tried == "12"


def test_a_campaign_half_by_hand_half_in_the_background_is_one_campaign(history):
    """Six accounts by hand, six in the background: twelve accounts - one campaign (was: six, too few). One wrong
    password Entra lists in both feeds under one id (the sign-in by hand and its background record) is one attempt.
    On time in 10-minute scans and read late in one scan alike."""
    people = staff(history, 13)
    attempts = campaign(people[:12], by_hand=range(0, 12, 2))
    twin = replace(attempts[0], interactive=False, client_app="Mobile Apps and Desktop clients")   # the same request
    until = attempts[-1].created + timedelta(hours=26)
    timely = on_time(history, attempts + [twin], until)
    assert timely == all_at_once(13, attempts + [twin], until)
    [(title, accounts, tried, _got_in)] = timely.values()
    assert list(timely) == [key(DAY1)] and "12 accounts" in title and tried == "12"
    assert all(p["upn"] in accounts for p in people[:12])


def test_background_wrong_passwords_read_days_late_are_judged_on_their_own_day(history):
    """RADAR was off from Tuesday night to Friday: the backlog brings Tuesday's background sign-ins (they are read back
    non_interactive_backlog_days, 7) - the campaign among them is found on its own day, as the scan on time found it.
    (A wrong password in the background read late reaches back as one by hand does: the days its campaign can lie in
    are judged.)"""
    people = staff(history, 13)
    attempts = campaign(people[:12])
    told = said(scan(history, attempts, attempts[-1].created + SETTLED)[key(DAY1)])
    other = SignInHistory(":memory:")
    try:
        staff(other, 13)
        friday = DAY1 + timedelta(days=3, hours=9)
        late = rules.slow_spray(RuleContext.build(read_late(other, attempts), other, {}, friday))
        assert {f.key: said(f) for f in late} == {key(DAY1): told}
    finally:
        other.close()


# ============================================================ what else reads them
def test_an_address_that_guessed_in_the_background_last_week_is_still_new_to_the_accounts_signing_in(history):
    """new_shared_ip: an address is established by what it did - a background wrong password, kept for the password
    spray only, does not make it so. A proxy that guessed in the background a week ago and now carries the sign-ins of
    three accounts is a new address shared by them (as before, when those wrong passwords were gone after 3 hours)."""
    proxy = "203.0.113.77"
    history.add([make_signin(-60 * 24 * 7 + i, id=f"g{i}", user_id=f"g{i}", upn=f"guessed{i}@contoso.com", ip=proxy,
                             asn=64777, error_code=50126, interactive=False) for i in range(3)])
    purge(history, T0)
    assert len(history.query(ip=proxy)) == 3                       # kept
    rows = [make_signin(i, id=f"s{i}", user_id=f"u{i}", upn=f"user{i}@contoso.com", ip=proxy, asn=64777, country="NL",
                        city="Amsterdam") for i in range(3)]
    history.add(rows)
    out = rules.new_shared_ip(RuleContext.build(rows, history, {}, T0 + timedelta(minutes=5)))
    assert [f.title for f in out] == [f"New IP used by 3 accounts: {proxy}"]


def test_a_client_that_guessed_in_the_background_last_week_is_still_one_nobody_used(history):
    """signin_wave: a client is known by what it did - a tool that guessed passwords in the background last week (kept
    for the password spray only) is still a client nobody used when a wave of sign-ins comes with it."""
    from test_wave import people, victim, wave

    people(history, 5)
    history.add([make_signin(-60 * 24 * 3, user_id=f"y{i}", upn=f"y{i}@contoso.com", ip=f"203.0.113.{150 + i}",
                             asn=64100 + i) for i in range(5)])   # the networks themselves are known in the tenant
    history.add([make_signin(-60 * 24 * 6 + i, id=f"g{i}", user_id=f"u{i}", upn=f"user{i}@contoso.com",
                             ip=f"203.0.113.{60 + i}", asn=64700 + i, error_code=50126, interactive=False,
                             user_agent="python-requests/2.31") for i in range(3)])
    purge(history, T0)
    assert len(history.query(codes=WRONG)) == 3                    # kept
    history.add([victim(i, 10 * i, asn=64100 + i, error_code=50074, user_agent="python-requests/2.31") for i in range(4)])
    out = wave(history)
    assert len(out) == 1 and "client 'python-requests/2.31'" in out[0].title


# ============================================================ the update
def old_purge(history, now):
    """The purge of the release before (1.0.15, and 1.0.16 before this change): every background sign-in after 3
    hours, the failed ones too."""
    purge(history, now)
    history.conn.execute("DELETE FROM signins WHERE interactive=0 AND ts<? AND id NOT IN (SELECT id FROM unjudged) "
                         "AND id NOT IN (SELECT id FROM held)", ((now - timedelta(hours=3)).timestamp(),))
    history.conn.commit()


def test_the_update_alone_changes_and_announces_nothing(history):
    """A history the release before kept: a campaign of twelve accounts by hand on Tuesday night, told; four more
    accounts tried in the background at the time - that release neither counted those nor kept them (purged after 3
    hours). After the update: a scan with nothing new, one that reads an ordinary sign-in of an account the campaign
    tried, and one a day later change nothing and announce nothing - the background wrong passwords of before the
    update are not there to count; those that come after it build up. The re-run after an update still does not run
    (the history does not hold every background sign-in)."""
    people = staff(history, 17)
    by_hand = campaign(people[:12], by_hand=range(12))
    background = campaign(people[12:16], first=DAY1 + timedelta(minutes=20), ip=50)
    center = AlertCenter(Store(":memory:"))
    # the release before: it read both, counted the wrong passwords by hand only, purged the background ones
    now = background[-1].created + SETTLED
    history.add(by_hand + background)
    before = rules.slow_spray(RuleContext.build(by_hand + background, history, {}, now,
                                                excluded={s.id for s in background}))
    assert [f.key for f in center.ingest("signin_threats", before, now=now)] == [key(DAY1)]
    old_purge(history, now + timedelta(hours=4))
    told = standing(center)
    assert "12 accounts" in told[key(DAY1)][0]
    # the update
    steps = ((now + timedelta(hours=5), []),
             (now + timedelta(hours=6), [ordinary(people[2], now + timedelta(hours=6, minutes=-1))]),
             (DAY1 + timedelta(hours=24, minutes=5), [ordinary(people[13], DAY1 + timedelta(hours=24, minutes=4))]))
    for when, new in steps:
        assert center.ingest("signin_threats", scan(history, new, when).values(), now=when) == [], when
        assert standing(center) == told, when
    assert not SignInThreatsPlugin._holds_everything(history)[0]
    # what fails at the password in the background from the update on is kept
    after = guess((DAY1 + timedelta(hours=25) - T0).total_seconds() / 60, people[16], 99, interactive=False)
    scan(history, [after], after.created + timedelta(minutes=1))
    purge(history, after.created + timedelta(days=2))
    assert history.get(after.id, interactive=False) is not None
