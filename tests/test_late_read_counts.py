"""Rules that count what happened within a time - wrong passwords from rotating addresses, on an account without MFA,
refused sign-ins on a disabled account, accounts on an address nobody used before - judge what a scan reads late
(RADAR was off over the weekend) as it was then: with what lay a window before it, and an address as new as it was at
the time. Episodes further apart than the window are still never added up, and a re-run of the rules after an update
keeps to the window up to now."""
from datetime import timedelta

from conftest import T0, make_signin
from radar.plugins.signin_threats import rules
from radar.plugins.signin_threats.rules import RuleContext
from test_account_context import SCANNER, directory
from test_signin_review import ELSEWHERE, MONDAY, guess, person, read_late

SATURDAY = T0 - timedelta(hours=36)    # (T0 is a Monday: Saturday noon UTC is in the week before, wherever RADAR runs)
TUESDAY = T0 + timedelta(hours=24)
HOURS = 60


# ============================================================ W1: a password attack from rotating addresses
def test_wrong_passwords_read_late_are_judged_with_the_three_days_before_them(history):
    alice = person(history, 1)
    # six wrong passwords on Friday, judged then: too few for an attack
    history.add([guess((-66 + 2 * i) * HOURS, alice, i) for i in range(6)])
    # three more on Saturday, read on Tuesday when the PC is on again: the nine are within 72 h of each other
    late = [guess(-36 * HOURS + 20 * i, alice, 10 + i) for i in range(3)]
    out = rules.distributed_attack(RuleContext.build(read_late(history, late), history, {}, TUESDAY))
    assert len(out) == 1 and out[0].fields["Failed attempts"] == "9" and "9 failed passwords from 9 IPs" in out[0].factors[0][1]
    # the week it happened in: an alert raised before the PC was switched off is brought up to date, not doubled
    assert rules._iso_week(late[-1].created) != rules._iso_week(TUESDAY)
    assert out[0].key == f"dpa|u1|{rules._iso_week(late[-1].created)}"


def test_a_re_run_of_the_rules_counts_wrong_passwords_within_the_window_up_to_now(history):
    alice = person(history, 1)
    history.add([guess((-66 + 2 * i) * HOURS, alice, i) for i in range(6)])
    late = [guess(-36 * HOURS + 20 * i, alice, 10 + i) for i in range(3)]
    rc = RuleContext.build(read_late(history, late), history, {}, TUESDAY)
    rc.rerun = True
    assert rules.distributed_attack(rc) == []


def test_wrong_passwords_days_apart_are_not_added_up_however_late_they_are_read(history):
    alice = person(history, 1)
    early = [guess(60 * i, alice, i) for i in range(4)]                          # four on one day ...
    later = [guess(4 * 24 * 60 + 60 * i, alice, 4 + i) for i in range(4)]       # ... four on the fourth day after
    rc = RuleContext.build(read_late(history, early + later), history, {}, T0 + timedelta(days=4, hours=6))
    assert rules.distributed_attack(rc) == []


# ============================================================ W2: wrong passwords on an account without MFA
def wrong(minute, i):
    return make_signin(minute, **{**SCANNER, "ip": f"192.0.2.{i}", "asn": 64600 + i, "country": "US",
                                  "error_code": 50126})


def test_a_wrong_password_on_an_account_without_mfa_read_late_counts_with_the_day_before_it(history):
    history.add([make_signin(-60 * 24 * d, **SCANNER) for d in range(1, 20)])
    history.add([wrong(-10 * 60, 1), wrong(-8 * 60, 2)])                        # judged then: two are too few
    late = [wrong(0, 3)]                                                        # the third, read 60 h later
    out = rules.mfa_exempt_watch(RuleContext.build(read_late(history, late), history, {}, MONDAY, accounts=directory()))
    assert [f.key for f in out] == [f"nomfa-attack|u-scanner|{rules._day(late[0].created)}"]
    assert out[0].fields["Distinct IPs"] == "3"
    rc = RuleContext.build(read_late(history, late), history, {}, MONDAY, accounts=directory())
    rc.rerun = True
    assert rules.mfa_exempt_watch(rc) == []


def test_wrong_passwords_on_an_account_without_mfa_two_days_apart_stay_apart(history):
    history.add([make_signin(-60 * 24 * d, **SCANNER) for d in range(1, 20)])
    late = [wrong(0, 1), wrong(30, 2), wrong(48 * 60, 3), wrong(48 * 60 + 30, 4)]
    rc = RuleContext.build(read_late(history, late), history, {}, T0 + timedelta(hours=50), accounts=directory())
    assert rules.mfa_exempt_watch(rc) == []


# ============================================================ W3: a disabled account that keeps being tried
def refused(minute):
    return make_signin(minute, user_id="u-direct", upn="old.account@contoso.com", interactive=False, error_code=50057,
                       failure_reason="The user account is disabled.", ip="203.0.113.99", asn=64500, country="US",
                       app="Microsoft Office", user_agent="node")


def tried(out):
    return [f for f in out if f.key.startswith("acctstate|dis-tried|")]


def test_refused_sign_ins_on_a_disabled_account_read_late_are_counted(history):
    late = [refused(5 * i) for i in range(12)]                                  # an hour of them on Friday evening
    out = tried(rules.account_state(RuleContext.build(read_late(history, late), history, {}, MONDAY,
                                                      accounts=directory())))
    assert [f.key for f in out] == [f"acctstate|dis-tried|u-direct|{rules._iso_week(late[-1].created)}"]
    assert out[0].fields["Attempts"] == "12" and "within 3 h" in out[0].summary


def test_refused_sign_ins_a_day_apart_are_two_short_runs_not_one_stream(history):
    late = [refused(5 * i) for i in range(6)] + [refused(24 * 60 + 5 * i) for i in range(6)]
    rc = RuleContext.build(read_late(history, late), history, {}, MONDAY, accounts=directory())
    assert tried(rules.account_state(rc)) == []


# ============================================================ W4: an address nobody used before, shared by accounts
def test_an_address_new_on_friday_and_read_on_monday_was_new_then(history):
    people = [person(history, i) for i in (1, 2)]
    proxy = dict(ELSEWHERE, ip="203.0.113.50")
    late = [make_signin(10 * n, **who, **proxy) for n, who in enumerate(people)]
    out = rules.new_shared_ip(RuleContext.build(read_late(history, late), history, {}, MONDAY))
    assert len(out) == 1 and out[0].title == "New IP used by 2 accounts: 203.0.113.50"
    assert out[0].key in {f"sharedip|203.0.113.50|{rules._day(s.created)}" for s in late}
    # a re-run of the rules after an update judges an address by how new it is now
    rc = RuleContext.build(read_late(history, late), history, {}, MONDAY)
    rc.rerun = True
    assert rules.new_shared_ip(rc) == []


def test_an_address_in_use_for_a_day_before_the_sign_ins_read_late_is_established(history):
    people = [person(history, i) for i in (1, 2, 3)]
    proxy = dict(ELSEWHERE, ip="203.0.113.51")
    history.add([make_signin(-30 * 60, **people[2], **proxy)])                  # Thursday: someone used it already
    late = [make_signin(10 * n, **who, **proxy) for n, who in enumerate(people[:2])]
    assert rules.new_shared_ip(RuleContext.build(read_late(history, late), history, {}, MONDAY)) == []
