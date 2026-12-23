"""A person's own completion is not judged by their own stopped attempt. The right password stopped by MFA from an
address makes that address a known attacker address (indicators: "a sign-in with the right password that MFA
stopped") - once a scan has judged the attempt, settle_minutes after it. When the person then completes the sign-in from
there, within COMPLETED_AFTER, one scan reading both raises nothing about the attempt and proves no mark; a scan in
between did. The mark must not count against that completion (RuleContext.own_completion): the completing sign-in is
judged as one scan judges it. Another account, a later sign-in or a failure from that address still meets the mark.

Scan-cuts worlds (scan_cuts_signins.py). Example data only."""
from datetime import timedelta


from scan_cuts_signins import LAGOS, PEOPLE, PUSH, base_world, cut_run, differences, one_scan
from test_scan_cuts_signins import ATTACKER, T, at, stopped_then_completed

A, B = PEOPLE[:2]
IP = "203.0.113.91"
MARK = "Known attacker address"
TIE = "Follows on from"


def country(state, who):
    return state["alerts"][f"country|{who.user_id}|NG"]


def own(alert):
    """An alert's factors but those a tie to another alert adds (the store's, not the rule's)."""
    return [[p, t] for p, t in alert["factors"] if not str(t).startswith(TIE)]


def marked(alert) -> bool:
    return any(str(t).startswith(MARK) for _p, t in alert["factors"])


def test_the_completion_20_minutes_later_is_judged_as_one_scan_judges_it(tmp_path):
    """Stopped by MFA from Lagos at 10:00, completed from there at 10:20. One scan reading both: a New country alert
    about the completion, Medium (60). A scan at 10:17 judged the attempt first ("Correct password used" - a LIMIT of
    the 15-minute wait, it stands): the completion's own rating is the one scan's all the same - no "Known attacker
    address: used in a sign-in with the right password that MFA stopped" (was: +15, High). So also with scans every 10
    minutes."""
    world = stopped_then_completed(20).finish()
    want = country(one_scan(tmp_path / "one", world).end_state(), A)
    assert not marked(want) and want["severity"] == 2
    for n, times in enumerate(([at(17)], [at(k) for k in range(-5, 45, 10)])):
        got = country(cut_run(tmp_path / f"cut{n}", world, times).end_state(), A)
        assert not marked(got), times
        assert own(got) == own(want), times


def test_the_completion_ends_the_same_as_in_one_scan_field_keys_and_ties_too(tmp_path):
    """What the user sees of the completion: the same alert as one scan makes - score, factors, no "Known attacker
    address" field, no attacker key, no tie to the "Correct password used" alert. What differs is that alert itself
    and what it saw (the LIMIT of the 15-minute wait)."""
    world = stopped_then_completed(20).finish()
    want = one_scan(tmp_path / "one", world).end_state()
    got = cut_run(tmp_path / "cut", world, [at(17)]).end_state()
    pwok = f"pwok|{A.user_id}|2026-11-10"
    assert country(got, A) == country(want, A)
    assert [d for d in differences(want, got) if not d.startswith((f"only in the second: {pwok} ", "keys: "))] == []
    assert not any(row[0] == f"country|{A.user_id}|NG" and row[1] == "attacker" for row in got["keys"])


def test_another_account_signing_in_from_there_still_meets_the_mark(tmp_path):
    """The person completed at 10:20 - and at 10:25 another account signs in from the same address: that is no
    completion of anybody's own attempt. The scan at 10:17 proved the mark; it counts against the other account."""
    w = base_world(2)
    w.signin(T, A, ip=IP, place=LAGOS, code=50074, steps=("Password",), failure="Strong Authentication is required.",
             **ATTACKER)
    w.signin(at(20), A, ip=IP, place=LAGOS, steps=PUSH, **ATTACKER)
    w.signin(at(25), B, ip=IP, place=LAGOS, steps=PUSH, **ATTACKER)
    got = cut_run(tmp_path / "cut", w.finish(after=timedelta(minutes=40)), [at(17)]).end_state()
    assert not marked(country(got, A))
    assert marked(country(got, B))


def test_the_same_account_45_minutes_later_still_meets_the_mark(tmp_path):
    """Signed in from that address 45 minutes after the stopped attempt: no completion of it (past COMPLETED_AFTER).
    The scan at 10:17 proved the mark; it counts against that sign-in - the New country alert about it says so. One
    scan reading both comes to the same: the sign-in 45 minutes later, without a device id, is no proof that the
    address is the person's (the attempt is rated as the scan at 10:17 rated it, Medium - a success that late counts
    as the person's place only from a device of their own), the mark is proved and counts."""
    world = stopped_then_completed(45).finish()
    cut = cut_run(tmp_path / "cut", world, [at(17)]).end_state()
    assert marked(country(cut, A))
    one = one_scan(tmp_path / "one", world).end_state()
    assert marked(country(one, A))
    assert differences(one, cut) == []


# ------------------------------------------------------------- the rule itself, sign-in by sign-in
def test_own_completion_is_the_completion_the_rule_takes_for_the_person(history):
    """own_completion: the same account's successful sign-in from the attempt's address, from 5 minutes before it to
    COMPLETED_AFTER (30 minutes) after it - nothing else. The attempts are looked up: the mark's time is that of the
    latest sign-in of the alert that proved it - here a second attempt, from another address, at 10:10."""
    from datetime import timedelta as td

    from conftest import T0, make_signin
    from radar.plugins.signin_threats import indicators
    from radar.plugins.signin_threats.rules import RuleContext

    stopped = make_signin(0, id="stop", ip=IP, error_code=50074, interactive=True)
    elsewhere = make_signin(10, id="stop2", ip="203.0.113.92", error_code=50074, interactive=True)
    history.add([stopped, elsewhere])
    mark = indicators.Indicator("ip", IP, "password_not_completed", "a sign-in with the right password that MFA stopped",
                                indicators.MEDIUM, "u1", "user1@contoso.com", T0 + td(minutes=10), T0 + td(days=7),
                                "pwok|u1|day", T0)
    history.add_indicators([mark])
    rc = RuleContext.build([], history, {}, T0 + td(hours=2))

    def at_(minutes, **kw):
        return make_signin(minutes, id=f"s{minutes}-{kw.get('user_id', 'u1')}-{kw.get('error_code', 0)}", ip=IP, **kw)

    spared = [at_(12), at_(25), at_(30)]
    met = [at_(31), at_(45), at_(25, user_id="u2", upn="user2@contoso.com"), at_(25, error_code=50126),
           make_signin(25, id="other-ip", ip="203.0.113.93")]
    assert [rc.own_completion(mark, s) for s in spared] == [True] * 3
    assert [rc.own_completion(mark, s) for s in met] == [False] * 5
    assert [rc.hostile(s) for s in spared] == [None] * 3
    assert [rc.hostile(s) is not None for s in met[:4]] == [True] * 4      # (the last one: another address, no mark)
