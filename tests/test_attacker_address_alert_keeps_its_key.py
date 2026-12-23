"""The alert about a known attacker address (hostile_reuse) is one alert for as long as the address stays proven: its key
carries the day the attacker was first there - not that of the proof, which moves on with the alert that proves it - and
keeps it when another proof follows, when the first one expires, and across the update from the version that named it
after the day of the proof. A new key would announce the same sign-ins again.

Example data only: contoso.com, documentation addresses, documentation AS numbers."""
import json
from datetime import timedelta

from conftest import T0, make_signin
from radar.plugin_api import Severity
from radar.plugins.signin_threats import indicators, rules
from radar.plugins.signin_threats.indicators import Indicator
from radar.plugins.signin_threats.rules import RuleContext
from scan_cuts_signins import AMSTERDAM, BASE, CARRIED, LAGOS, PEOPLE, SAO_PAULO, base_world, cut_run, failed_password

ANNA = dict(user_id="u1", upn="anna@contoso.com")
BOB = dict(user_id="u2", upn="bob@contoso.com")
CARL = dict(user_id="u3", upn="carl@contoso.com")
DORA = dict(user_id="u4", upn="dora@contoso.com")
X = "203.0.113.150"
THERE = dict(ip=X, asn=64511, country="NG", city="Lagos", os="Linux", browser="Firefox 140.0")
D = timedelta(days=1)


def mark(who, when, begun=None, source="session_theft", proof="alert", points=indicators.HIGH):
    return Indicator("ip", X, source, "a stolen session", points, who["user_id"], who["upn"], when, when + 7 * D, proof,
                     begun or when)


def kept_before(history, who, when, source="session_theft", **fields):
    """A mark as an earlier version kept it: without the day of its alert's key (1.0.15: without proof and begin)."""
    data = json.loads(mark(who, when, source=source).to_json())
    for name in ("proof", "begun", "alert_day"):
        del data[name]
    data.update(fields)
    history.conn.execute("INSERT INTO indicators(kind, value, source, user_id, ts, expires, data) VALUES(?,?,?,?,?,?,?)",
                         ("ip", X, source, who["user_id"], when.timestamp(), (when + 7 * D).timestamp(), json.dumps(data)))


def reuse(history, now):
    """As a scan does it: the marks that expired go first."""
    history.purge_indicators(now)
    return {f.key: f for f in rules.hostile_reuse(RuleContext.build([], history, {}, now))}


def key(when):
    return f"hostile-ip|{X}|{rules._day(when)}"


def test_the_sign_in_is_told_once_while_the_attack_that_proved_the_address_goes_on(tmp_path):
    """A password attack on one account gets in from the address, another account signs in from it the same day; the
    guessing goes on the next days, and the proof's time with it."""
    w = base_world(3)
    a, b = PEOPLE[:2]
    t = BASE + timedelta(hours=1)
    for k in range(10):
        failed_password(w, t + timedelta(minutes=3 * k), a, f"192.0.2.{10 + k}", dict(SAO_PAULO, asn=64520 + k))
    w.signin(t + timedelta(minutes=40), a, ip=X, place=LAGOS, os_="Linux", browser="Firefox 140.0", session="q")
    w.signin(t + timedelta(hours=2), b, ip=X, place=LAGOS, os_="Linux", browser="Firefox 140.0", session="r")
    for d in (1, 2):
        failed_password(w, t + d * D, a, f"192.0.2.{50 + d}", dict(SAO_PAULO, asn=64540 + d))
    r = cut_run(tmp_path / "run", w.finish(), [BASE + timedelta(minutes=30 * k) for k in range(1, 100)])
    assert [k for k in r.end_state()["alerts"] if k.startswith("hostile-ip")] == [key(t)]
    assert len([k for _at, k, *_ in r.announced() if k.startswith("hostile-ip")]) == 1


def test_the_first_proof_expiring_changes_nothing(history):
    """Two accounts phished through the address three days apart; a third one was only tried from it. When the first
    proof expires the alert is the same - also in whom it does not name: the first victim is no news."""
    history.add([make_signin(0, **ANNA, **THERE), make_signin(60, **CARL, **THERE, error_code=50126),
                 make_signin(3 * 1440, **BOB, **THERE)])
    history.add_indicators([mark(ANNA, T0)])
    history.add_indicators([mark(BOB, T0 + 3 * D, source="aitm_replay", proof="other")])
    before, after = (reuse(history, T0 + 7 * D + timedelta(hours=h)) for h in (-1, 1))
    assert list(before) == list(after) == [key(T0)]
    for f in (before[key(T0)], after[key(T0)]):
        assert f.subjects == ["carl@contoso.com"] and (f.severity, f.score) == (Severity.MEDIUM, 45)
    # (it counts against nothing any more; with the last proof the first one goes as well)
    assert [m.user_id for m in history.indicators(T0 + 7 * D + timedelta(hours=1))] == ["u2"]
    assert reuse(history, T0 + 10 * D + timedelta(hours=1)) == {} and history.address_marks(X) == []


def test_whole_scans_keep_the_alert_when_the_first_proof_expires(tmp_path):
    w = base_world(3)
    a, b, c = PEOPLE[:3]
    t = BASE + timedelta(hours=1)
    w.signin(t, a, ip=X, place=AMSTERDAM, session="za")
    w.signin(t + timedelta(minutes=60), c, ip=X, place=AMSTERDAM, session="zc", steps=CARRIED)
    w.signin(t + 3 * D, b, ip=X, place=AMSTERDAM, session="zb")
    w.signin(t + 9 * D, c, ip=c.home_ip, device=c.laptop, managed=True)
    r = cut_run(tmp_path / "run", w.finish(), [BASE + timedelta(hours=4 * k) for k in range(1, 54)])
    assert len([k for k in r.end_state()["alerts"] if k.startswith("hostile-ip")]) == 1


def test_an_address_proved_again_after_its_marks_expired_gets_an_alert_of_its_own(history):
    history.add([make_signin(60, **CARL, **THERE), make_signin(9 * 1440 + 60, **DORA, **THERE)])
    history.add_indicators([mark(ANNA, T0)])
    assert list(reuse(history, T0 + D)) == [key(T0)]
    history.purge_indicators(T0 + 8 * D)
    history.add_indicators([mark(BOB, T0 + 9 * D)])
    assert list(reuse(history, T0 + 10 * D)) == [key(T0 + 9 * D)]


def test_a_proof_read_later_that_began_the_day_before_does_not_rename_the_alert(history):
    history.add([make_signin(60, **CARL, **THERE)])
    history.add_indicators([mark(ANNA, T0)])
    history.add_indicators([mark(BOB, T0 - D, source="aitm_replay", proof="other")])
    assert list(reuse(history, T0 + timedelta(hours=2))) == [key(T0)]


# ============================================================ the update
def test_an_alert_of_the_version_before_keeps_its_key_when_its_proof_goes_on(history):
    """1.0.15 named the alert after the day of the proof. The alert that proved it is read further after the update,
    and an earlier build of this version kept a beginning that was the person's own sign-in at home."""
    history.add([make_signin(60, **CARL, **THERE)])
    kept_before(history, ANNA, T0, proof="alert", begun=(T0 - D).isoformat())
    assert list(reuse(history, T0 + timedelta(hours=2))) == [key(T0)]
    assert history.address_marks(X)[0].begun is None
    history.add_indicators([mark(ANNA, T0 + D, begun=T0 - 2 * D)])
    assert list(reuse(history, T0 + D + timedelta(hours=1))) == [key(T0)]
    [m] = history.address_marks(X)
    assert (m.begun, m.when) == (T0 - 2 * D, T0 + D)


def test_two_marks_of_the_version_before_keep_the_key_of_the_first(history):
    history.add([make_signin(60, **CARL, **THERE)])
    kept_before(history, ANNA, T0)
    kept_before(history, BOB, T0 + 2 * D, source="aitm_replay")
    assert list(reuse(history, T0 + 3 * D)) == [key(T0)] == list(reuse(history, T0 + 8 * D))
    history.add_indicators([mark(DORA, T0 + 8 * D, source="brute_force", proof="third")])
    assert list(reuse(history, T0 + 8 * D + timedelta(hours=1))) == [key(T0)]


def test_a_mark_reads_back_as_it_was_kept(history):
    history.add_indicators([mark(ANNA, T0)])
    [m] = history.address_marks(X)
    assert m.alert_day == rules._day(T0) and Indicator.from_json(m.to_json()) == m
