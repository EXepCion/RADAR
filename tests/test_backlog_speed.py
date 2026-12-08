"""A backlog of days (RADAR was off over a weekend) is judged in the time a scan has: the session rule reads a
session's sign-ins once, not once for each new sign-in of it - and still pairs each sign-in only with what lies
within its own hours."""
from datetime import timedelta

from radar.plugins.signin_threats import rules
from radar.plugins.signin_threats.rules import RuleContext

from conftest import T0, make_signin
from test_attacker_discounts import ABROAD, HOME, LAPTOP, USER

HOUR = 60


def build(history, new, monkeypatch=None):
    history.add(list(new))
    rc = RuleContext.build(list(new), history, {}, T0 + timedelta(hours=2))
    asked = []
    if monkeypatch is not None:
        query = type(history).query
        monkeypatch.setattr(type(history), "query", lambda self, *a, **kw: asked.append(kw.get("session_id")) or query(self, *a, **kw))
    return rc, asked


def test_a_sessions_sign_ins_are_read_once_however_many_of_them_are_new(history, monkeypatch):
    new = [make_signin(-m, session_id="S1", interactive=False, **USER, **HOME, **LAPTOP) for m in range(300)]
    new += [make_signin(-m, session_id="S2", interactive=False, **USER, **HOME, **LAPTOP) for m in range(300)]
    rc, asked = build(history, new, monkeypatch)
    assert rules.session_theft(rc) == []
    assert sorted(s for s in asked if s) == ["S1", "S2"]


def test_each_sign_in_is_still_paired_only_within_its_own_hours(history):
    """Abroad 30 hours ago; at home an hour after that (a pair) and again now (too long after it: no pair of today)."""
    history.add([make_signin(-30 * HOUR, session_id="S1", **USER, **ABROAD)])
    then = make_signin(-29 * HOUR, session_id="S1", **USER, **HOME, **LAPTOP)
    now = make_signin(0, session_id="S1", **USER, **HOME, **LAPTOP)
    rc, _ = build(history, [then, now])
    found = rules.session_theft(rc)
    assert len(found) == 1 and found[0].occurred_at <= T0 - timedelta(hours=29)


def test_the_closest_use_from_elsewhere_is_the_pair_as_before(history):
    history.add([make_signin(-5 * HOUR, session_id="S1", **USER, **ABROAD),
                 make_signin(-10, session_id="S1", **USER, **ABROAD)])
    now = make_signin(0, session_id="S1", **USER, **HOME, **LAPTOP)
    rc, _ = build(history, [now])
    (f,) = rules.session_theft(rc)
    assert any("10 min" in r or "simultaneous" in r.lower() or "minutes" in r for _p, r in f.factors)


def test_the_aitm_rule_reads_a_session_once_too(history, monkeypatch):
    new = [make_signin(-m, session_id="S1", interactive=False, asn=64500, **USER) for m in range(300)]
    rc, asked = build(history, new, monkeypatch)
    rules.aitm_replay(rc)
    assert [s for s in asked if s] == ["S1"]


def test_a_sessions_sign_ins_between_two_times_are_the_same_read_once_or_each_time(history):
    rows = [make_signin(-m * 7, session_id="S1", interactive=False, **USER) for m in range(200)]
    rows += [make_signin(-5, session_id="S1", error_code=50126, **USER), make_signin(-5, session_id="S2", **USER)]
    rc, _ = build(history, rows[:50])
    for lo, hi in ((-30 * HOUR, 0), (-60, -10), (-3, 9), (-40 * HOUR, -20 * HOUR), (-7, -7)):
        start, end = T0 + timedelta(minutes=lo), T0 + timedelta(minutes=hi)
        assert [s.id for s in rc.session_signins("S1", start, end)] == \
            [s.id for s in history.query(start, end, session_id="S1", success=True)]


def test_thousands_of_sessions_new_at_once_are_judged_in_seconds(history):
    """Three days off: tens of thousands of background sign-ins of thousands of sessions are new in one scan."""
    import time

    new = [make_signin(-m % 4000, session_id=f"S{m % 4000}", interactive=False, asn=64500, **USER) for m in range(20000)]
    rc, _ = build(history, new)
    started = time.perf_counter()
    rules.session_theft(rc), rules.aitm_replay(rc)
    assert time.perf_counter() - started < 20
