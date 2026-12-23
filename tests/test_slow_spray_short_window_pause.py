"""A campaign across the tenant that took in two campaigns of one network and day (one alert, however long the pause
between them) stays what it was when a later scan looks at it again: where that scan begins to read, the first of the
two is read as well."""
from datetime import datetime, timedelta
from conftest import T0
from radar.alerts import AlertCenter
from radar.store import Store
from radar.plugins.signin_threats import rules
from radar.plugins.signin_threats.rules import RuleContext
from test_failed_background_kept import purge
from test_signin_review import guess, staff
from test_slow_spray_looked_at_again import ordinary, standing, key

TUE = datetime(2026, 11, 10, 0, 0).astimezone()


def test_a_campaign_keeps_what_it_took_in_from_before_a_pause_of_a_short_window(history):
    people = staff(history, 40)
    m = lambda t: (t - T0).total_seconds() / 60
    net = lambda i: dict(ip=f"203.0.113.{i}", asn=64511)
    s = [guess(m(TUE + timedelta(hours=1, minutes=5 * n)), people[n], 0, **net(n + 1)) for n in range(9)]
    s += [guess(m(TUE + timedelta(hours=22, minutes=5 * n)), people[9 + n], 0, **net(n + 20)) for n in range(9)]
    s += [guess(m(TUE + timedelta(hours=24, minutes=5 + 2 * n)), people[18 + n], n + 1) for n in range(16)]
    later = ordinary(people[20], TUE + timedelta(hours=40))        # Wednesday 16:00, an ordinary sign-in
    center, read, said = AlertCenter(Store(":memory:")), 0, []
    signins = s + [later]
    now = TUE
    while now < later.created + timedelta(minutes=10):
        now += timedelta(minutes=10)
        new = [x for x in signins[read:] if x.created <= now]; read += len(new)
        history.add(new)
        center.ingest("signin_threats", rules.slow_spray(RuleContext.build(new, history, {"slow_spray": {"window_hours": 6}}, now)), now=now)
        history.set_spray_settled(now - rules.TYPO_PUT_RIGHT[1]); purge(history, now)
        t = standing(center).get(key(TUE + timedelta(days=1)))
        if t and (not said or said[-1][1:] != (t[0], t[2])):
            said.append((now.strftime("%a %H:%M"), t[0], t[2]))
    assert said[-1][2] == "34", said[-3:]
