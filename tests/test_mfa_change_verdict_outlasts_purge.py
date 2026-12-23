"""The alert about an MFA change is judged again by every scan for a day after the change - and it says the same
whether the account's background sign-ins of that time are still in the history or not. Those are kept 3 hours
(non_interactive_retention_hours), the sign-ins by hand 30 days: the rule reads the background ones by the runs of
activity (SignInHistory.activity), which are kept as long as the sign-ins by hand. Where the change was made from, what
signed in afterwards, the score, the title and the fields: the same for the scan on time, the scans hours later, a
history that keeps the background sign-ins as long as the rest (720 hours) and one scan that reads it all late.

Example data only: contoso.com, documentation addresses, documentation AS numbers."""
from dataclasses import replace
from datetime import timedelta

from conftest import T0, make_signin
from radar.plugins.signin_threats import rules
from radar.plugins.signin_threats.history import SignInHistory
from radar.plugins.signin_threats.models import AccountChange
from radar.plugins.signin_threats.rules import RuleContext

ANNA = dict(user_id="u1", upn="anna@contoso.com")
BOB = dict(user_id="u2", upn="bob@contoso.com")
LAPTOP = dict(device_id="lap1", device_name="LAPTOP-2", trust_type="Azure AD joined", compliant=True, os="Windows10",
              browser="Edge 131.0")
HOME = dict(ip="198.51.100.124", asn=64501, country="FI", city="Helsinki")
PROXY = dict(ip="192.0.2.77", asn=64510, country="NL", city="Amsterdam")        # the phishing proxy
STOLEN = dict(ip="203.0.113.150", asn=64511, country="NG", city="Lagos")        # where the stolen session is used
BACKGROUND = dict(interactive=False, client_app="Mobile Apps and Desktop clients")
DAY = T0.replace(hour=0, minute=0, second=0)


def at(hh, mm, ss=0, **kw):
    return make_signin(((DAY + timedelta(hours=hh, minutes=mm, seconds=ss)) - T0).total_seconds() / 60, **kw)


def change(hh, mm, ss=0, who=ANNA, kind="method_added", detail="User registered Authenticator App with Notification and Code",
           actor_ip="", app_id=""):
    return AccountChange(id=f"c-{who['user_id']}-{hh}{mm}{kind}", created=DAY + timedelta(hours=hh, minutes=mm, seconds=ss),
                         user_id=who["user_id"], upn=who["upn"], kind=kind, detail=detail, actor=who["upn"],
                         actor_ip=actor_ip, app_id=app_id)


def baseline(history, who, place=HOME, device=LAPTOP):
    """Weeks of the person's laptop at home, by hand and in the background."""
    history.add([make_signin(-60 * 24 * d - h * 60, **who, **place, **device, **(BACKGROUND if h else {}))
                 for d in range(3, 20) for h in range(3)])


def verdict(f):
    """What the user reads of an alert: level, score, title, reasons, fields (the evidence lists the sign-ins)."""
    return (f.severity, f.score, f.title, tuple(f.factors), tuple(sorted(f.fields.items())))


def judged(history, now, key, settings=None, new=()):
    rc = RuleContext.build(list(new), history, settings or {}, now)
    return {f.key: verdict(f) for f in rules.mfa_change(rc)}.get(key)


def scans(world, changes, start, until, keep_background_hours=3, settings=None, setup=None):
    """A scan every 10 minutes from ``start`` to ``until``: each stores what happened since the one before (sign-ins
    and changes; the first one everything up to it), judges the account changes, and purges as a scan does (30 days;
    the background sign-ins after ``keep_background_hours``). Each scan's verdict on each change's alert, by time."""
    history = SignInHistory(":memory:")
    try:
        if setup:
            setup(history)
        signins, changes = sorted(world, key=lambda s: s.created), sorted(changes, key=lambda c: c.created)
        out, now, read, told = [], start, 0, 0
        while now <= until:
            new = [s for s in signins[read:] if s.created <= now]
            read += len(new)
            history.add(new)
            history.add_changes([c for c in changes[told:] if c.created <= now])
            told = sum(1 for c in changes if c.created <= now)
            rc = RuleContext.build(new, history, settings or {}, now)
            out.append((now, {f.key: verdict(f) for f in rules.mfa_change(rc)}))
            history.purge(now - timedelta(days=30), now - timedelta(hours=keep_background_hours), unknown_from=now)
            now += timedelta(minutes=10)
        return out
    finally:
        history.close()


def read_late(world, changes, now, settings=None, setup=None):
    """The same read in one scan at ``now`` (the PC was off): stored, judged - nothing purged yet."""
    history = SignInHistory(":memory:")
    try:
        if setup:
            setup(history)
        history.add(list(world), unjudged=True)
        history.add_changes(list(changes))
        rc = RuleContext.build(history.pending()[1], history, settings or {}, now)
        return {f.key: verdict(f) for f in rules.mfa_change(rc)}
    finally:
        history.close()


def same_whenever_judged(world, changes, start, until, settings=None, setup=None):
    """The scans at the default retention against the same scans keeping the background sign-ins 720 hours: the same
    verdict at every scan - and the last one is what one scan reading it all late says. Returns the scans' verdicts."""
    short = scans(world, changes, start, until, settings=settings, setup=setup)
    long = scans(world, changes, start, until, keep_background_hours=720, settings=settings, setup=setup)
    for (when, purged), (_when, kept) in zip(short, long):
        assert purged == kept, when
    assert short[-1][1] == read_late(world, changes, until, settings=settings, setup=setup)
    return short


# ============================================================ the change made from a stolen session
def stolen_session():
    """Anna is phished at 11:25 through a proxy; the attacker's session is used in the background from another
    address from 11:45 on, and from there - the address the audit log names - an Authenticator is registered at 11:55.
    Her laptop at home goes on in the background meanwhile; the stolen session is used again at 13:15."""
    session = dict(session_id="sess-stolen", os="Windows10")
    world = [at(10, 3, 43, **ANNA, **HOME, **LAPTOP),
             at(11, 25, 35, **ANNA, **PROXY, **session, browser="Edge 131.0")]
    world += [at(11, m, 34, **ANNA, **HOME, **LAPTOP, **BACKGROUND) for m in (42, 53)]
    world += [at(12, 12, 34, **ANNA, **HOME, **LAPTOP, **BACKGROUND)]
    world += [at(h, m, 35, **ANNA, **STOLEN, **session, **BACKGROUND, browser="")
              for h, m in ((11, 45), (11, 55), (12, 5), (12, 15), (13, 15))]
    return world, [change(11, 55, 35, actor_ip=STOLEN["ip"])]


def test_the_change_made_from_a_stolen_session_is_said_the_same_when_its_background_sign_ins_are_gone():
    """On time the change was made from the stolen session's address (its background sign-in at the time of the
    change), and what came from there afterwards is that session going on. Three hours later those background sign-ins
    are gone (their run of activity is not): the alert still says the change was made from there - not from the
    phishing proxy as the nearest sign-in -, and that session's later sign-in is no "new network afterwards": no
    second announcement with ", then new device/network"."""
    world, changes = stolen_session()
    key = f"mfachg|u1|{rules._day(changes[0].created)}"
    out = same_whenever_judged(world, changes, DAY + timedelta(hours=11, minutes=30), DAY + timedelta(hours=16),
                               setup=lambda h: baseline(h, ANNA))
    told = [v[key] for _when, v in out if key in v]
    first = next(v[key] for when, v in out if when >= DAY + timedelta(hours=12, minutes=20))
    assert all(v == first for v in told[told.index(first):])         # from the scan after its last sign-in on: one verdict
    _sev, _score, title, factors, fields = first
    assert title == "MFA method registered for anna@contoso.com"
    assert dict(fields)["Change made from"].startswith("Lagos, NG (203.0.113.150")
    assert not any(t.startswith("Afterwards: sign-in") for _p, t in factors), factors


def test_the_change_made_from_an_address_proved_an_attackers_minutes_before_is_judged_with_that_proof_whenever_judged():
    """The stolen session's first sign-in from 203.0.113.150 (11:45) proved that address an attacker's (a session-theft
    alert), the phishing proxy's sign-in proved 192.0.2.77. The change made from 203.0.113.150 at 11:55 is judged with
    that proof - the session's sign-in at the time of the change came after it - on time and at every scan after, when
    the background sign-ins of the session are gone and only its run of activity (whose first sign-in is the one that
    proved the address) is left."""
    from radar.plugins.signin_threats import indicators
    from radar.plugins.signin_threats.indicators import Indicator

    world, changes = stolen_session()
    key = f"mfachg|u1|{rules._day(changes[0].created)}"

    def setup(history):
        baseline(history, ANNA)
        marks = [(STOLEN["ip"], "session_theft", "a stolen session", timedelta(hours=11, minutes=45, seconds=35)),
                 (PROXY["ip"], "aitm_replay", "a phishing proxy / replayed session", timedelta(hours=11, minutes=25, seconds=35))]
        history.add_indicators([Indicator("ip", ip, source, reason, indicators.HIGH, "u1", "anna@contoso.com", DAY + when,
                                          DAY + when + timedelta(days=7), f"proof|{source}", DAY + when)
                                for ip, source, reason, when in marks])

    out = same_whenever_judged(world, changes, DAY + timedelta(hours=11, minutes=30), DAY + timedelta(hours=16), setup=setup)
    told = {v[key] for when, v in out if key in v and when >= DAY + timedelta(hours=12, minutes=20)}
    assert len(told) == 1
    [(_sev, _score, title, factors, fields)] = told
    made = [t for _p, t in factors if t.startswith("Change made from ")]
    assert made and made[0].startswith("Change made from Lagos, NG (203.0.113.150") and "Known attacker address" in made[0]
    assert not title.endswith(", then new device/network")


# ============================================================ the nearest sign-in of a self-service reset
def test_the_nearest_sign_in_of_a_self_service_reset_stays_named_when_the_background_sign_ins_are_gone():
    """Bob resets his password himself at 09:00 from his home line (the audit log names that address; the reset
    portal needs no sign-in); his laptop signs in from the office in the background all morning. On time the alert
    names that as the nearest sign-in and weighs it; hours later - the background sign-ins gone, their run of activity
    not - it says and scores the same: no "not in the local history", no score that rises from 0."""
    office = dict(ip="198.51.100.150", asn=64502, country="DK", city="Copenhagen")
    laptop = dict(LAPTOP, device_id="lap2", device_name="PC-BOB")
    world = [at(8, m, **BOB, **office, **laptop, **BACKGROUND) for m in range(0, 60, 15)]
    world += [at(9, m, **BOB, **office, **laptop, **BACKGROUND) for m in range(5, 60, 15)]
    changes = [change(9, 0, who=BOB, kind="password_reset_self", detail="User reset password",
                      actor_ip="203.0.113.30")]
    key = f"mfachg|u2|{rules._day(changes[0].created)}"
    settings = {"trusted_ips": {"198.51.100.150": "Copenhagen office"}}
    out = same_whenever_judged(world, changes, DAY + timedelta(hours=9), DAY + timedelta(hours=14), settings=settings,
                               setup=lambda h: baseline(h, BOB, office, laptop))
    told = {v[key] for _when, v in out if key in v}
    assert len(told) == 1
    [(_sev, _score, _title, factors, fields)] = told
    assert dict(fields)["Change made from"].startswith("203.0.113.30 (by the audit log); nearest sign-in: Copenhagen, DK")
    assert not any("not in the local history" in t for _p, t in factors)


# ============================================================ a new device afterwards
def test_a_new_network_in_the_background_after_the_change_stays_in_the_alert_when_its_sign_ins_are_gone():
    """An Authenticator is registered by hand from a hosting network; ten minutes later a background sign-in from
    another new network follows (a token at work). High, ", then new device/network" - on time, and at every scan of
    the day after, when that background sign-in is long gone (its run of activity is not): the alert is not lowered."""
    hosting = dict(ip="192.0.2.44", asn=64505, country="CA", city="Toronto", os="Windows10", browser="Chrome 141.0")
    world = [at(12, 0, **ANNA, **hosting, app_id="19db86c3-b2b9-44cc-b339-36da233a3be2"),
             at(12, 11, **ANNA, ip="203.0.113.9", asn=64503, country="CA", city="Toronto", os="Linux",
                browser="Firefox 140.0", **BACKGROUND)]
    changes = [change(12, 1, app_id="19db86c3-b2b9-44cc-b339-36da233a3be2")]
    key = f"mfachg|u1|{rules._day(changes[0].created)}"
    out = same_whenever_judged(world, changes, DAY + timedelta(hours=12, minutes=10), DAY + timedelta(hours=20),
                               setup=lambda h: baseline(h, ANNA))
    told = {v[key] for when, v in out if key in v and when >= DAY + timedelta(hours=12, minutes=20)}
    assert len(told) == 1
    [(_sev, _score, title, _factors, fields)] = told
    assert title.endswith(", then new device/network")
    assert "203.0.113.9" in dict(fields)["New devices/networks afterwards"]


def test_a_new_device_signing_in_since_before_the_change_is_said_as_such_whenever_judged():
    """A new phone of the account signs in in the background from 10:00 on (first seen that morning: not the account's
    own yet when the change is made); Anna registers an Authenticator on her laptop at home at 11:00. What signed in
    afterwards from a new device is that phone, which went on from before the change - said so, with the time it began,
    on time and at every scan after, whether its background sign-ins are still there or not."""
    phone = dict(device_id="ph1", device_name="Pixel", os="Android", browser="", ip="203.0.113.60", asn=64504,
                 country="FI", city="Helsinki")
    world = [at(10, m, **ANNA, **phone, **BACKGROUND) for m in range(0, 60, 20)]
    world += [at(11, m, **ANNA, **phone, **BACKGROUND) for m in range(0, 60, 20)]
    world += [at(10, 58, **ANNA, **HOME, **LAPTOP, app_id="19db86c3-b2b9-44cc-b339-36da233a3be2")]
    changes = [change(11, 0, app_id="19db86c3-b2b9-44cc-b339-36da233a3be2")]
    key = f"mfachg|u1|{rules._day(changes[0].created)}"
    out = same_whenever_judged(world, changes, DAY + timedelta(hours=11, minutes=10), DAY + timedelta(hours=17),
                               setup=lambda h: baseline(h, ANNA))
    told = {v[key] for _when, v in out if key in v}
    assert len(told) == 1
    [(_sev, _score, title, factors, fields)] = told
    assert title.endswith(", then new device/network")
    began = rules.timefmt.clock(DAY + timedelta(hours=10))
    assert any(t.startswith(f"Afterwards: sign-ins from a new device and network since {began}, before the change:")
               for _p, t in factors), factors
    assert dict(fields)["New devices/networks afterwards"].startswith(
        f"since {rules.timefmt.stamp(DAY + timedelta(hours=10))} Helsinki, FI (203.0.113.60")


def test_a_change_read_late_with_its_background_sign_ins_says_what_the_scans_on_time_said():
    """The stolen-session world read in one scan the next morning (the PC was off; the background sign-ins of the day
    before are all there - they are purged only after the scan that judged them): the alert says what the scans on
    time said - from where the change was made, and that nothing new signed in afterwards."""
    world, changes = stolen_session()
    key = f"mfachg|u1|{rules._day(changes[0].created)}"
    on_time = scans(world, changes, DAY + timedelta(hours=11, minutes=30), DAY + timedelta(hours=13, minutes=30),
                    setup=lambda h: baseline(h, ANNA))[-1][1][key]
    late = read_late(world, changes, DAY + timedelta(hours=13, minutes=30), setup=lambda h: baseline(h, ANNA))[key]
    assert late == on_time
    # (the next morning, a day after the change: out of the rule's 24 hours as when RADAR ran - a change read late is
    # judged however old it is: changes_read_from)
    history = SignInHistory(":memory:")
    try:
        baseline(history, ANNA)
        history.add(list(world), unjudged=True)
        history.add_changes(list(changes))
        rc = RuleContext.build(history.pending()[1], history, {}, DAY + timedelta(hours=31))
        rc.changes_read_from = DAY
        found = {f.key: verdict(f) for f in rules.mfa_change(rc)}
        assert found[key][2] == on_time[2] and dict(found[key][4])["Change made from"] == dict(on_time[4])["Change made from"]
    finally:
        history.close()


def test_the_moment_a_run_stands_for_is_the_one_nearest_the_change():
    """(The helper the rule judges a run of activity by: a sign-in by hand stands for itself, a run for the moment
    of it nearest the change - its first sign-in where it began after it.)"""
    s = make_signin(0, **ANNA)
    assert rules._as_of(s, s.created) is s
    later = rules._as_of(s, s.created + timedelta(minutes=5))
    assert later.created == s.created + timedelta(minutes=5) and later.id == s.id and replace(later, created=s.created) == s
