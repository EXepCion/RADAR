"""Random worlds (seeded): the slow spray on time - a scan every 10 minutes, each reading what came since the one
before - ends with the same alerts as one scan that read it all late. Bursts of wrong passwords of all sizes and paces,
from residential proxies or from one of two networks nobody here signs in from, by hand or in the background, some
listed in both feeds; typos the person puts right by hand from there, guesses that worked, ordinary sign-ins of
accounts the campaigns tried. A campaign found once stays what it was as more is read (rules._campaigns): a network's
campaign merged into the next day's campaign across the tenant is part of that one whichever scan read what.

The default run tries ``RADAR_SPRAY_SEEDS`` worlds (12); the wide run sets it higher: ``RADAR_SPRAY_SEEDS=400``.
Example data only: contoso.com, documentation addresses, documentation AS numbers."""
import os
import random
from dataclasses import replace
from datetime import timedelta

import pytest

from conftest import T0, make_signin
from radar.alerts import AlertCenter
from radar.plugins.signin_threats import rules
from radar.store import Store
from test_failed_background_kept import all_at_once, purge
from test_signin_review import guess, staff
from test_slow_spray_looked_at_again import EVENING, ordinary, scan, standing

SEEDS = int(os.environ.get("RADAR_SPRAY_SEEDS", "12") or 12)


def on_time(history, signins, until):
    """A scan every 10 minutes from the first sign-in to ``until``, each reading what came since the one before, as the
    plug-in runs them: stored, judged, its findings stored as the app stores them - and then the line up to where it
    judged the wrong passwords settled kept (SignInHistory.set_spray_settled) and the history purged."""
    center, signins = AlertCenter(Store(":memory:")), sorted(signins, key=lambda s: s.created)
    now, read = signins[0].created, 0
    while now < until:
        now += timedelta(minutes=10)
        new = [s for s in signins[read:] if s.created <= now]
        read += len(new)
        center.ingest("signin_threats", scan(history, new, now).values(), now=now)
        history.set_spray_settled(now - rules.TYPO_PUT_RIGHT[1])
        purge(history, now)
    return standing(center)


def world(history, seed):
    rnd = random.Random(seed)
    people = staff(history, 40)
    out = []
    t = EVENING - timedelta(hours=rnd.randint(0, 20))
    ip = 1
    for _burst in range(rnd.randint(2, 5)):
        size = rnd.randint(4, 14)
        every = rnd.choice([3, 10, 25, 60, 100, 140, 160])
        asn = rnd.choice([None, None, 64511, 64512])
        bg = rnd.random() < 0.5
        for who in rnd.sample(people, size):
            kw = dict(interactive=not (bg and rnd.random() < 0.5))
            if not kw["interactive"]:
                kw["client_app"] = "Mobile Apps and Desktop clients"
            if asn:
                kw.update(ip=f"203.0.113.{ip % 250}", asn=asn)
            s = guess((t - T0).total_seconds() / 60, who, ip, **kw)
            out.append(s)
            if s.interactive and rnd.random() < 0.2:      # Entra lists it in both feeds
                out.append(replace(s, interactive=False, client_app="Mobile Apps and Desktop clients"))
            if rnd.random() < 0.15:                       # a typo the person puts right by hand from there
                out.append(make_signin((t + timedelta(minutes=rnd.uniform(1, 20)) - T0).total_seconds() / 60,
                                       **who, ip=s.ip, asn=s.asn, country=s.country, city=s.city))
            if rnd.random() < 0.1:                        # a guess that worked (by hand, no device)
                out.append(make_signin((t + timedelta(minutes=rnd.uniform(1, 600)) - T0).total_seconds() / 60,
                                       **who, ip=s.ip, asn=s.asn, country=s.country, city=s.city))
            ip += 1
            t += timedelta(minutes=every * rnd.uniform(0.5, 1.5))
        t += timedelta(hours=rnd.choice([0.5, 1, 3, 6, 12, 20]))
    end = max(s.created for s in out)
    for _ in range(6):
        out.append(ordinary(rnd.choice(people), end - timedelta(hours=20) + timedelta(hours=rnd.uniform(0, 45))))
    return out


# (1, 13 and 14 were where a merge went stale: always among them)
@pytest.mark.parametrize("seed", sorted(set(range(SEEDS)) | {1, 13, 14}))
def test_on_time_and_read_late_say_the_same(history, seed):
    signins = world(history, seed)
    until = max(s.created for s in signins) + timedelta(minutes=40)
    assert on_time(history, signins, until) == all_at_once(40, signins, until)
