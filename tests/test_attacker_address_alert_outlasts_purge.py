"""The alert about a known attacker address (hostile_reuse) is made again by every scan while the address is marked. What
it says about the sign-ins from the address does not depend on whether their background rows are still in the history:
those are kept 3 hours (non_interactive_retention_hours), the sign-ins by hand 30 days - the successful background
sign-ins are read by their runs of activity (SignInHistory.activity), kept as long as the sign-ins by hand. A later
sign-in from the address adds its account to the alert and never takes out the account the alert was about.

Example data only: contoso.com, documentation addresses, documentation AS numbers."""
from datetime import timedelta

from conftest import T0, make_signin
from radar.correlation import SECURE_FIELD
from radar.plugins.signin_threats import indicators, rules
from radar.plugins.signin_threats.history import SignInHistory
from radar.plugins.signin_threats.indicators import Indicator
from radar.plugins.signin_threats.rules import RuleContext

ANNA = dict(user_id="u1", upn="anna@contoso.com")
BOB = dict(user_id="u2", upn="bob@contoso.com")
CAROL = dict(user_id="u3", upn="carol@contoso.com")
LAPTOP = dict(trust_type="Azure AD joined", compliant=True, os="Windows10", browser="Edge 131.0")
HOME = dict(ip="198.51.100.124", asn=64501, country="FI", city="Helsinki")
X = "203.0.113.150"
STOLEN = dict(ip=X, asn=64511, country="NG", city="Lagos", os="Windows10", browser="")
BACKGROUND = dict(interactive=False, client_app="Mobile Apps and Desktop clients")
DAY = T0.replace(hour=0, minute=0, second=0)
MARKED = DAY + timedelta(hours=11, minutes=45, seconds=35)   # the stolen session's first sign-in proved the address


def at(when, **kw):
    return make_signin((when - T0).total_seconds() / 60, **kw)


def setup(history):
    """Weeks of each person's laptop at home; the address proved an attacker's (a session-theft alert about anna)."""
    for n, who in enumerate((ANNA, BOB, CAROL)):
        history.add([make_signin(-60 * 24 * d - h * 60, **who, **HOME, **LAPTOP, device_id=f"lap{n}",
                                 **(BACKGROUND if h else {})) for d in range(3, 20) for h in range(3)])
    history.add_indicators([Indicator("ip", X, "session_theft", "a stolen session", indicators.HIGH, "u1",
                                      "anna@contoso.com", MARKED, MARKED + timedelta(days=7), "theft|u1", MARKED)])


def alert(f):
    """What the user reads of the alert: level, score, title, reasons, fields, accounts."""
    return (f.severity, f.score, f.title, tuple(f.factors), tuple(sorted(f.fields.items())), tuple(f.subjects))


def scans(world, times, keep_background_hours=3):
    """A scan at each of ``times``: it stores what happened up to it, makes the address's alert, and purges as a scan
    does (30 days; the background sign-ins after ``keep_background_hours``). Each scan's alerts by key."""
    history = SignInHistory(":memory:")
    try:
        setup(history)
        signins, read, out = sorted(world, key=lambda s: s.created), 0, []
        for now in times:
            new = [s for s in signins[read:] if s.created <= now]
            read += len(new)
            history.add(new)
            out.append((now, {f.key: alert(f) for f in rules.hostile_reuse(RuleContext.build(new, history, {}, now))}))
            history.purge(now - timedelta(days=30), now - timedelta(hours=keep_background_hours), unknown_from=now)
        return out
    finally:
        history.close()


def every_10_minutes(begin, end):
    out, now = [], begin
    while now <= end:
        out.append(now)
        now += timedelta(minutes=10)
    return out


def stolen_session():
    """Anna's stolen session goes on in the background from the address after the sign-in that proved it; carol's
    phone signs in from there in the background at 13:00 (on the attacker's network: a session of hers he holds)."""
    world = [at(DAY + timedelta(hours=11, minutes=m, seconds=35), **ANNA, **STOLEN, **BACKGROUND, session_id="sess-a")
             for m in (45, 55)]
    world += [at(DAY + timedelta(hours=12, minutes=m, seconds=35), **ANNA, **STOLEN, **BACKGROUND, session_id="sess-a")
              for m in (5, 15)]
    world += [at(DAY + timedelta(hours=13), **CAROL, **STOLEN, **BACKGROUND, session_id="sess-c")]
    return world


def test_the_alert_names_the_accounts_whose_background_sign_ins_from_the_address_are_gone():
    """Every scan of the day makes the alert again: the same at the default retention as when the background
    sign-ins are kept 720 hours - anna (her session going on after the mark) and carol, long after their background
    sign-ins from there are gone."""
    world = stolen_session()
    times = every_10_minutes(DAY + timedelta(hours=11, minutes=50), DAY + timedelta(hours=18))
    short, long = scans(world, times), scans(world, times, keep_background_hours=720)
    for (when, purged), (_when, kept) in zip(short, long):
        assert purged == kept, when
    key = f"hostile-ip|{X}|{rules._day(MARKED)}"
    final = short[-1][1][key]
    assert final[2] == "Signed in from a known attacker address: anna@contoso.com, carol@contoso.com"
    assert dict(final[4])[SECURE_FIELD] == "anna@contoso.com, carol@contoso.com"


def test_a_later_sign_in_from_the_address_adds_its_account_and_takes_none_out():
    """Three days later bob signs in by hand from the address: the alert is made again with him - and still names
    anna and carol, whose background sign-ins of that day are long gone; to secure: all three. As with the background
    sign-ins kept 720 hours."""
    world = stolen_session() + [at(DAY + timedelta(days=3, hours=10), **BOB, **STOLEN, client_app="Browser")]
    times = every_10_minutes(DAY + timedelta(hours=11, minutes=50), DAY + timedelta(hours=14)) + [
        DAY + timedelta(hours=18), DAY + timedelta(days=1, hours=9), DAY + timedelta(days=3, hours=10, minutes=10)]
    short, long = scans(world, times), scans(world, times, keep_background_hours=720)
    key = f"hostile-ip|{X}|{rules._day(MARKED)}"
    assert short[-1][1][key] == long[-1][1][key]
    later = short[-1][1][key]
    assert later[2] == "Signed in from a known attacker address: anna@contoso.com, bob@contoso.com, carol@contoso.com"
    assert dict(later[4])[SECURE_FIELD] == "anna@contoso.com, bob@contoso.com, carol@contoso.com"
    assert later[5] == ("anna@contoso.com", "bob@contoso.com", "carol@contoso.com")


def test_the_sign_ins_the_address_was_marked_for_are_no_reuse_and_a_session_that_went_on_is():
    """The sign-in that proved the address is the account's own part of the alert that proved it: alone, it makes no
    alert about the address - whether a scan reads it at once or hours later from its run of activity. The session
    going on from there after it is a sign-in from a known attacker address."""
    proof = [at(MARKED, **ANNA, **STOLEN, **BACKGROUND, session_id="sess-a")]
    times = every_10_minutes(DAY + timedelta(hours=11, minutes=50), DAY + timedelta(hours=16))
    assert all(found == {} for _when, found in scans(proof, times))
    went_on = proof + [at(MARKED + timedelta(minutes=30), **ANNA, **STOLEN, **BACKGROUND, session_id="sess-a")]
    found = scans(went_on, times)
    key = f"hostile-ip|{X}|{rules._day(MARKED)}"
    assert all(v.get(key, (0, 0, ""))[2] == "Signed in from a known attacker address: anna@contoso.com"
               for when, v in found if when >= MARKED + timedelta(minutes=30))


# ============================================================ what follows on from the alert
def test_a_later_sign_in_from_the_address_tells_nothing_about_the_first_account_again():
    """As a scan makes and stores the alerts (the checks, the attacker addresses they prove and the alert about their
    reuse, the proof keys, the alert store with its ties): anna is phished through a proxy at 11:25 (an AiTM alert, a
    new country), her stolen session is used from 203.0.113.150 in the background (a session-theft alert, which proves
    that address), the session goes on from there (the attacker-address alert names her). Three days later bob signs
    in from 203.0.113.150: his own new country is told - and nothing about anna again. The attacker-address alert,
    made again, still names anna to secure: her alerts go no further than it, nothing of hers follows on from it."""
    from radar.alerts import AlertCenter
    from radar.plugin_api import Severity
    from radar.plugins.signin_threats import proofkeys
    from radar.store import Store

    proxy = dict(ip="192.0.2.77", asn=64510, country="NL", city="Amsterdam", lat=52.37, lon=4.90)
    lagos = dict(STOLEN, asn=64509, lat=6.52, lon=3.38)
    settings = {"scoring": {"lookup_asn_names": False, "extra_asns": {"64510": ["Example Hosting", "hosting"]}}}
    world = [at(DAY + timedelta(hours=11, minutes=25, seconds=35), **ANNA, **proxy, os="Windows10", browser="Edge 131.0",
                session_id="sess-a", auth_methods=["Password", "Mobile app notification"],
                auth_requirement="multiFactorAuthentication")]
    world += [at(DAY + timedelta(hours=11, minutes=45 + 10 * k, seconds=35), **ANNA, **lagos, **BACKGROUND,
                 session_id="sess-a") for k in range(4)]
    world += [at(DAY + timedelta(days=3, hours=10), **BOB, **lagos, client_app="Browser", session_id="sess-b")]
    world.sort(key=lambda s: s.created)
    times = every_10_minutes(DAY + timedelta(hours=11, minutes=30), DAY + timedelta(hours=16)) + [
        DAY + timedelta(hours=20), DAY + timedelta(days=1, hours=9), DAY + timedelta(days=3, hours=10, minutes=10)]
    history, center = SignInHistory(":memory:"), AlertCenter(Store(":memory:"))
    try:
        for n, who in enumerate((ANNA, BOB)):
            history.add([make_signin(-60 * 24 * d - h * 60, **who, **HOME, **LAPTOP, device_id=f"lap{n}",
                                     **(BACKGROUND if h else {})) for d in range(3, 20) for h in range(3)])
        told, read = [], 0
        for now in times:
            new = [s for s in world[read:] if s.created <= now]
            read += len(new)
            history.add(new)
            rc = RuleContext.build(new, history, settings, now)
            findings = rules.aitm_replay(rc) + rules.session_theft(rc) + rules.new_country(rc)
            indicators.apply(rc, findings)          # (the addresses they prove, and the alert about their reuse)
            findings = rules.fold_same_signin(findings)
            proofkeys.attach(rc, findings)
            told.append((now, sorted(a.key for a in center.ingest("signin_threats", findings, Severity.LOW, now=now,
                                                                  quiet=[]))))
            history.purge(now - timedelta(days=30), now - timedelta(hours=3), unknown_from=now)
    finally:
        history.close()
    key, day = f"hostile-ip|{X}|{rules._day(MARKED)}", rules._day(world[0].created)
    assert [keys for _when, keys in told if keys] == [
        [f"aitm|u1|{day}", "country|u1|NL"], [f"session|u1|sess-a|{day}"], [key], ["country|u2|NG"]]
    alerts = {a.key: a for a in center.recent()}
    assert alerts[key].title == "Signed in from a known attacker address: anna@contoso.com, bob@contoso.com"
    assert alerts[key].fields[SECURE_FIELD] == "anna@contoso.com, bob@contoso.com"
    for k in (f"aitm|u1|{day}", "country|u1|NL", f"session|u1|sess-a|{day}"):
        assert not [t for _p, t in alerts[k].factors if t.startswith("Follows on from")], k


# ============================================================ the limit: what the history does not keep
def test_limit_a_background_attempt_other_than_a_wrong_password_is_named_only_while_it_is_kept():
    """THE LIMIT, as it stands: a background sign-in that failed other than at the password - here carol's stolen token,
    stopped by Conditional Access (53003) - is kept 3 hours (SignInHistory.purge keeps only background wrong passwords
    as long as the sign-ins by hand), and the record of activity holds only successful sign-ins. The alert names carol
    while that sign-in is kept; made again after it went, with nothing else of hers from there, it no longer does.
    (Kept 720 hours, it would.) Anna, whose session went on from there, stays named either way."""
    world = stolen_session()[:-1] + [at(DAY + timedelta(hours=13), **CAROL, **STOLEN, **BACKGROUND, error_code=53003,
                                        session_id="sess-c")]
    times = every_10_minutes(DAY + timedelta(hours=11, minutes=50), DAY + timedelta(hours=16, minutes=30))
    key = f"hostile-ip|{X}|{rules._day(MARKED)}"
    short, long = scans(world, times), scans(world, times, keep_background_hours=720)
    on_time = short[times.index(DAY + timedelta(hours=13, minutes=10))][1][key]
    later, kept = short[-1][1][key], long[-1][1][key]
    assert dict(on_time[4])[SECURE_FIELD] == "anna@contoso.com, carol@contoso.com" == dict(kept[4])[SECURE_FIELD]
    assert dict(later[4])[SECURE_FIELD] == "anna@contoso.com" and "carol" not in dict(later[4])["Accounts"]
