"""A slow spray whose last wrong passwords a scan read before they could count (they wait TYPO_PUT_RIGHT, 30 minutes)
is judged by the next scan, however long that one is in coming - the PC asleep, RADAR closed, a long scan interval -
and whatever it reads: the wrong passwords that settled after the last scan that judged them (and got its alerts into
the store: SignInHistory.spray_settled) are owed a judgement.

Example data only: contoso.com, documentation addresses, documentation AS numbers."""
from datetime import timedelta

from radar.plugins.signin_threats import rules
from radar.plugins.signin_threats.rules import RuleContext
from scan_cuts_signins import BASE, PEOPLE, Radar, base_world
from test_signin_review import staff
from test_slow_spray_looked_at_again import DAY1, SETTLED, campaign, key, ordinary, scan


def delivered(history, new, now):
    """One scan at ``now`` that read ``new``, as the plug-in runs it: its alerts by key - and, once they are in the
    alert store, the line up to where it judged the wrong passwords settled kept in the history."""
    found = scan(history, new, now)
    history.set_spray_settled(now - rules.TYPO_PUT_RIGHT[1])
    return found


def test_a_campaign_read_just_before_a_pause_is_told_by_the_scan_after_it(history):
    """Twelve accounts within 17 minutes; a scan 5 minutes after the last attempt reads them all - too fresh to count
    (TYPO_PUT_RIGHT). The PC sleeps; the next scan comes 2 hours later and reads a sign-in of a colleague the campaign
    did not try: it tells the campaign."""
    people = staff(history, 13)
    attempts = campaign(people[:12])
    assert scan(history, attempts, attempts[-1].created + timedelta(minutes=5)) == {}
    colleague = ordinary(people[12], attempts[-1].created + timedelta(hours=2))
    after = scan(history, [colleague], colleague.created + timedelta(minutes=1))
    assert list(after) == [key(DAY1)]


def test_the_same_read_by_scans_every_10_minutes_is_told(history):
    people = staff(history, 13)
    attempts = campaign(people[:12])
    assert scan(history, attempts, attempts[-1].created + timedelta(minutes=5)) == {}
    told = {}
    now = attempts[-1].created + timedelta(minutes=5)
    while now < attempts[-1].created + SETTLED + timedelta(minutes=10):
        now += timedelta(minutes=10)
        told.update(scan(history, [], now))
    assert list(told) == [key(DAY1)]


def test_the_scan_after_the_pause_tells_it_with_the_line_the_scan_before_kept(history):
    """The same as the plug-in keeps it: the scan before the pause judged the wrong passwords settled up to 25 minutes
    before the attempts - those that settled after that line are owed, also two hours later with nothing new of the
    campaign; and once told, the scans after it (nothing new) tell nothing more."""
    people = staff(history, 13)
    attempts = campaign(people[:12])
    assert delivered(history, attempts, attempts[-1].created + timedelta(minutes=5)) == {}
    colleague = ordinary(people[12], attempts[-1].created + timedelta(hours=2))
    after = delivered(history, [colleague], colleague.created + timedelta(minutes=1))
    assert list(after) == [key(DAY1)] and "12 accounts" in after[key(DAY1)].title
    assert delivered(history, [], colleague.created + timedelta(minutes=11)) == {}


def test_after_a_weekend_off_with_nothing_new_but_an_unrelated_sign_in_it_is_told(history):
    """Read on Friday night 5 minutes after the last attempt, then RADAR is closed until Monday morning (two and a half
    days): the first scan on Monday reads one sign-in of a colleague the campaign did not try - and tells it, of the day
    it was (the days it judges reach back to the line the last scan kept)."""
    people = staff(history, 13)
    attempts = campaign(people[:12])
    assert delivered(history, attempts, attempts[-1].created + timedelta(minutes=5)) == {}
    monday = attempts[-1].created + timedelta(days=2, hours=12)
    after = delivered(history, [ordinary(people[12], monday)], monday + timedelta(minutes=1))
    assert list(after) == [key(DAY1)] and after[key(DAY1)].fields["Failed attempts"] == "12"


def test_a_scan_whose_alerts_never_reached_the_store_keeps_the_line_where_it_was(history):
    """The scan after the attempts settled ran the rule, but its alerts never reached the alert store (RADAR closed
    before it delivered them): the line stays - the next scan, two hours later and with nothing new of the campaign,
    still tells it."""
    people = staff(history, 13)
    attempts = campaign(people[:12])
    assert delivered(history, attempts, attempts[-1].created + timedelta(minutes=5)) == {}
    lost = scan(history, [], attempts[-1].created + SETTLED)                # (found - but never delivered)
    assert list(lost) == [key(DAY1)]
    colleague = ordinary(people[12], attempts[-1].created + timedelta(hours=2))
    after = delivered(history, [colleague], colleague.created + timedelta(minutes=1))
    assert list(after) == [key(DAY1)]


def test_the_line_is_never_moved_back(history):
    line = DAY1 + timedelta(hours=3)
    assert history.spray_settled() is None
    history.set_spray_settled(line)
    history.set_spray_settled(line - timedelta(hours=1))
    assert history.spray_settled() == line
    history.set_spray_settled(line + timedelta(minutes=10))
    assert history.spray_settled() == line + timedelta(minutes=10)


def test_a_run_of_the_rules_by_itself_judges_every_wrong_password_it_holds(history):
    """A re-run of the rules over hours of the history (RuleContext rerun) is no scan: it does not go by the line the
    scans kept - nor move it."""
    people = staff(history, 13)
    attempts = campaign(people[:12])
    history.add(attempts)
    history.set_spray_settled(attempts[-1].created + timedelta(hours=5))   # (judged long after)
    rc = RuleContext.build(attempts, history, {}, attempts[-1].created + SETTLED)
    rc.rerun = True                                                          # (as the plug-in's re-run sets it)
    assert [f.key for f in rules.slow_spray(rc)] == [key(DAY1)]
    assert history.spray_settled() == attempts[-1].created + timedelta(hours=5)


# ============================================================ the plug-in keeps the line once its alerts are delivered
def spray_world():
    """Twelve accounts with ten days of their own sign-ins (the baseline); an hour after the warm-up, wrong passwords
    for all twelve within 17 minutes from residential proxies abroad."""
    w = base_world(12)
    for n, p in enumerate(PEOPLE[:12]):
        w.signin(BASE + timedelta(hours=1, minutes=1.5 * n), p, ip=f"203.0.113.{100 + n}",
                 place=dict(country="NL", city="Amsterdam", lat=52.37, lon=4.90, asn=64700 + n), code=50126, steps=(),
                 failed_step="Password")
    return w.finish()


def line_of(radar):
    from radar.plugins.signin_threats.history import SignInHistory
    history = SignInHistory(radar.data_dir / "signins.db")
    try:
        return history.spray_settled()
    finally:
        history.close()


def test_the_plugin_keeps_the_line_of_each_delivered_scan_and_tells_the_campaign_after_a_pause(tmp_path):
    w = spray_world()
    radar = Radar(tmp_path, w)
    radar.settle(w.start)
    assert line_of(radar) == w.start - rules.TYPO_PUT_RIGHT[1]
    last = BASE + timedelta(hours=1, minutes=1.5 * 11)
    radar.scan(last + timedelta(minutes=5))                                          # all read: too fresh to count
    assert line_of(radar) == last + timedelta(minutes=5) - rules.TYPO_PUT_RIGHT[1]
    assert not [k for k in radar.end_state()["alerts"] if k.startswith("slowspray")]
    radar.scan(last + timedelta(hours=2))                                            # (asleep till then; nothing new)
    assert [k for k in radar.end_state()["alerts"] if k.startswith("slowspray")] == [key(last)]
    assert line_of(radar) == last + timedelta(hours=2) - rules.TYPO_PUT_RIGHT[1]


def test_the_plugin_moves_no_line_while_the_baseline_is_owed(tmp_path):
    w = spray_world()
    radar = Radar(tmp_path, w, settings={"max_pages_per_run": 2}, page_size=7)
    first = radar.scan(w.start)
    assert first.again and line_of(radar) is None                       # (owed: no check ran)
    radar.settle(w.start)
    assert line_of(radar) == w.start - rules.TYPO_PUT_RIGHT[1]


def test_switched_off_the_slow_spray_owes_nothing_and_switched_on_again_judges_from_then_on(tmp_path):
    """The slow spray switched off while the campaign comes: the scans move the line all the same - switched on again
    days later, it judges from the last scan on, not every wrong password of the days it was off (as before)."""
    w = spray_world()
    w.rules_off.add("slow_spray")
    radar = Radar(tmp_path, w)
    radar.settle(w.start)
    radar.scan(w.end + timedelta(hours=1))                              # (the wrong passwords settled by then)
    assert line_of(radar) == w.end + timedelta(hours=1) - rules.TYPO_PUT_RIGHT[1]
    radar.rules = radar.rules | {"slow_spray"}
    radar.scan(w.end + timedelta(days=2))
    assert not [k for k in radar.end_state()["alerts"] if k.startswith("slowspray")]
