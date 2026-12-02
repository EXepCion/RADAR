"""Rules that count attempts within a time - wrong passwords from rotating addresses (72 h), on an account without MFA
(24 h), refused sign-ins on a disabled account (3 h) - and a backlog of days read in one scan (the PC was off): every
episode in it is judged, each with its own window, not only the latest. Attempts days apart are still never added
up; where two episodes fall in the period of one alert (the same day or week), that alert shows each with its own
count; and the run of the rules after an update keeps to the window up to now."""
from datetime import datetime, timedelta

from conftest import T0, make_signin
from radar.plugins.signin_threats import rules
from radar.plugins.signin_threats.rules import RuleContext
from test_account_context import SCANNER, directory
from test_late_read_counts import refused, tried, wrong
from test_signin_review import guess, person, read_late

DAY = 24 * 60                       # minutes
EPISODES = "Separate episodes"      # the field that names each episode of an alert, with its own count


def week(dt):
    return rules._iso_week(dt)


def attack(who, minute, first_ip, n=9):
    """``n`` wrong passwords ten minutes apart, each from another address on another network."""
    return [guess(minute + 10 * k, who, first_ip + k) for k in range(n)]


# ============================================================ a password attack from rotating addresses (72 h)
def test_two_password_attacks_a_week_apart_read_late_in_one_scan_are_two_alerts(history):
    alice = person(history, 1)
    before = attack(alice, -4 * DAY, 1)                      # Thursday of the week before (T0 is a Monday)
    after = attack(alice, DAY, 20)                           # Tuesday
    now = T0 + timedelta(days=2)                             # Wednesday: RADAR was off since Thursday morning
    out = rules.distributed_attack(RuleContext.build(read_late(history, before + after), history, {}, now))
    assert week(before[-1].created) != week(now)
    assert sorted(f.key for f in out) == sorted([f"dpa|u1|{week(before[-1].created)}", f"dpa|u1|{week(now)}"])
    assert [f.fields["Failed attempts"] for f in out] == ["9", "9"] and not any(EPISODES in f.fields for f in out)
    rc = RuleContext.build(read_late(history, []), history, {}, now)
    rc.rerun = True                                          # a re-run of the rules: the window up to now only
    assert [f.key for f in rules.distributed_attack(rc)] == [f"dpa|u1|{week(now)}"]


def test_two_password_attacks_in_one_week_are_one_alert_that_shows_each_without_adding_them_up(history):
    alice = person(history, 1)
    tuesday = attack(alice, DAY, 1)
    friday = attack(alice, 4 * DAY, 20, n=12)
    now = T0 + timedelta(days=5)                             # Saturday
    out = rules.distributed_attack(RuleContext.build(read_late(history, tuesday + friday), history, {}, now))
    assert [f.key for f in out] == [f"dpa|u1|{week(now)}"]
    f = out[0]
    assert f.fields["Failed attempts"] == "12" and "12 failed passwords from 12 IPs" in f.factors[0][1]   # not 21
    episodes = f.fields[EPISODES].splitlines()
    assert len(episodes) == 2 and "9 failed passwords from 9 IPs" in episodes[0] and "12 failed" in episodes[1]
    assert {r["Sign-in ID"] for r in f.evidence} == {s.id for s in tuesday + friday}
    assert f.occurred_at == tuesday[0].created


def test_a_single_password_attack_read_late_keeps_the_key_of_its_week(history):
    alice = person(history, 1)
    before = attack(alice, -4 * DAY, 1)
    out = rules.distributed_attack(RuleContext.build(read_late(history, before), history, {}, T0 + timedelta(days=2)))
    assert [f.key for f in out] == [f"dpa|u1|{week(before[-1].created)}"] and EPISODES not in out[0].fields


def test_a_campaign_that_comes_back_names_each_account_once_in_the_alert_of_its_week(history):
    people = [person(history, i) for i in (1, 2)]
    # the same two accounts on Tuesday and on Friday of one week: one campaign of two accounts, not of four
    late = [s for n, who in enumerate(people) for s in attack(who, DAY + n, 1 + 40 * n) + attack(who, 4 * DAY + n, 20 + 40 * n)]
    now = T0 + timedelta(days=5)
    out = rules.distributed_attack(RuleContext.build(read_late(history, late), history, {}, now))
    assert [f.key for f in out] == [f"dpa-campaign|{week(now)}"]
    assert out[0].title.startswith("Password attack from rotating IPs on 2 accounts")


def test_a_campaign_in_two_weeks_is_an_alert_for_each_week(history):
    people = [person(history, i) for i in (1, 2)]
    late = [s for n, who in enumerate(people) for s in attack(who, -4 * DAY + n, 1 + 40 * n) + attack(who, DAY + n, 20 + 40 * n)]
    now = T0 + timedelta(days=2)
    out = rules.distributed_attack(RuleContext.build(read_late(history, late), history, {}, now))
    assert sorted(f.key for f in out) == sorted([f"dpa-campaign|{week(T0 - timedelta(days=4))}", f"dpa-campaign|{week(now)}"])
    assert all(f.title.startswith("Password attack from rotating IPs on 2 accounts") for f in out)


def test_a_wrong_password_every_half_day_for_five_days_is_no_attack_however_late_it_is_read(history):
    alice = person(history, 1)
    thin = [guess(12 * 60 * k, alice, 1 + k) for k in range(10)]          # at most 7 within any 72 h
    assert rules.distributed_attack(RuleContext.build(read_late(history, thin), history, {}, T0 + timedelta(days=5))) == []


# ============================================================ wrong passwords on an account without MFA (24 h)
def scanner(history):
    history.add([make_signin(-60 * 24 * d, **SCANNER) for d in range(1, 20)])


def wrong_at(when, i):
    return wrong((when - T0).total_seconds() / 60, i)


def test_password_attacks_on_an_account_without_mfa_days_apart_read_late_are_two_alerts(history):
    scanner(history)
    tuesday = [wrong(DAY + 10 * k, 1 + k) for k in range(3)]
    thursday = [wrong(3 * DAY + 10 * k, 10 + k) for k in range(4)]
    now = T0 + timedelta(days=4)                             # Friday: Thursday's lie within the 24 h up to now
    out = rules.mfa_exempt_watch(RuleContext.build(read_late(history, tuesday + thursday), history, {}, now,
                                                   accounts=directory()))
    assert sorted(f.key for f in out) == sorted([f"nomfa-attack|u-scanner|{rules._day(tuesday[-1].created)}",
                                                 f"nomfa-attack|u-scanner|{rules._day(now)}"])
    assert sorted(f.fields["Distinct IPs"] for f in out) == ["3", "4"] and not any(EPISODES in f.fields for f in out)
    rc = RuleContext.build(read_late(history, []), history, {}, now, accounts=directory())
    rc.rerun = True
    assert [f.key for f in rules.mfa_exempt_watch(rc)] == [f"nomfa-attack|u-scanner|{rules._day(now)}"]


def test_two_bursts_on_one_day_are_one_alert_on_an_account_without_mfa_that_shows_both(history):
    scanner(history)
    noon = datetime(2026, 11, 10, 12, 0).astimezone()        # local noon: the same day wherever RADAR runs
    morning = [wrong_at(noon - timedelta(hours=2, minutes=-5 * k), 1 + k) for k in range(3)]
    afternoon = [wrong_at(noon + timedelta(hours=2, minutes=5 * k), 10 + k) for k in range(4)]
    settings = {"mfa_exempt_watch": {"window_hours": 1}}
    out = rules.mfa_exempt_watch(RuleContext.build(read_late(history, morning + afternoon), history, settings,
                                                   noon + timedelta(days=2), accounts=directory()))
    assert [f.key for f in out] == [f"nomfa-attack|u-scanner|{rules._day(noon)}"]
    f = out[0]
    assert f.fields["Distinct IPs"] == "4" and f.summary.startswith("4 failed password attempts")   # not 7
    assert len(f.fields[EPISODES].splitlines()) == 2
    assert {r["Sign-in ID"] for r in f.evidence} == {s.id for s in morning + afternoon}


def test_a_single_password_attack_on_an_account_without_mfa_keeps_the_key_of_its_day(history):
    scanner(history)
    tuesday = [wrong(DAY + 10 * k, 1 + k) for k in range(3)]
    out = rules.mfa_exempt_watch(RuleContext.build(read_late(history, tuesday), history, {}, T0 + timedelta(days=4),
                                                   accounts=directory()))
    assert [f.key for f in out] == [f"nomfa-attack|u-scanner|{rules._day(tuesday[-1].created)}"]
    assert EPISODES not in out[0].fields


def test_two_wrong_passwords_every_thirty_hours_are_no_attack_on_an_account_without_mfa(history):
    scanner(history)
    thin = [wrong(30 * 60 * k + 10 * j, 1 + 2 * k + j) for k in range(4) for j in range(2)]
    rc = RuleContext.build(read_late(history, thin), history, {}, T0 + timedelta(hours=100), accounts=directory())
    assert rules.mfa_exempt_watch(rc) == []


# ============================================================ refused sign-ins on a disabled account (3 h)
def test_a_disabled_account_tried_in_two_weeks_read_late_is_an_alert_for_each_week(history):
    before = [refused(-4 * DAY + 5 * k) for k in range(12)]  # Thursday of the week before
    after = [refused(DAY + 5 * k) for k in range(12)]        # Tuesday, until 12:55 UTC
    now = T0 + timedelta(days=2)
    out = tried(rules.account_state(RuleContext.build(read_late(history, before + after), history, {}, now,
                                                      accounts=directory())))
    assert sorted(f.key for f in out) == sorted([f"acctstate|dis-tried|u-direct|{week(before[-1].created)}",
                                                 f"acctstate|dis-tried|u-direct|{week(after[-1].created)}"])
    assert [f.fields["Attempts"] for f in out] == ["12", "12"] and not any(EPISODES in f.fields for f in out)


def test_a_re_run_of_the_rules_counts_the_disabled_account_within_the_window_up_to_now(history):
    before = [refused(-4 * DAY + 5 * k) for k in range(12)]
    after = [refused(DAY + 5 * k) for k in range(12)]
    now = after[-1].created + timedelta(hours=1)             # Tuesday's lie within the 3 h up to now
    rc = RuleContext.build(read_late(history, before + after), history, {}, now, accounts=directory())
    assert len(tried(rules.account_state(rc))) == 2
    rc = RuleContext.build(read_late(history, []), history, {}, now, accounts=directory())
    rc.rerun = True
    assert [f.key for f in tried(rules.account_state(rc))] == [f"acctstate|dis-tried|u-direct|{week(now)}"]


def test_a_disabled_account_tried_twice_in_one_week_is_one_alert_that_shows_both_runs(history):
    tuesday = [refused(DAY + 5 * k) for k in range(15)]
    friday = [refused(4 * DAY + 5 * k) for k in range(12)]
    out = tried(rules.account_state(RuleContext.build(read_late(history, tuesday + friday), history, {},
                                                      T0 + timedelta(days=5), accounts=directory())))
    assert [f.key for f in out] == [f"acctstate|dis-tried|u-direct|{week(friday[-1].created)}"]
    f = out[0]
    assert f.fields["Attempts"] == "15" and f.summary.startswith("15 sign-in attempts")              # not 27
    lines = f.fields[EPISODES].splitlines()
    assert len(lines) == 2 and "15 attempts" in lines[0] and "12 attempts" in lines[1]
    assert {r["Sign-in ID"] for r in f.evidence} == {s.id for s in tuesday + friday}


def test_a_slow_stream_on_a_disabled_account_for_two_days_is_no_alert(history):
    stream = [refused(25 * k) for k in range(115)]           # at most 8 within any 3 h
    rc = RuleContext.build(read_late(history, stream), history, {}, T0 + timedelta(hours=49), accounts=directory())
    assert tried(rules.account_state(rc)) == []


# ============================================================ the cost of a long backlog
def test_a_long_backlog_is_counted_once_per_window_found_not_once_per_sign_in(history):
    now = T0 + timedelta(days=5)
    rc = RuleContext.build([], history, {}, now)
    calls = []

    def count(rows):
        def counted(begin, end):
            calls.append(end)
            return [s for s in rows if begin <= s.created <= end]
        return counted

    steady = [refused(5 * k) for k in range(12 * 24 * 5)]   # every five minutes for five days
    spans = rules._judged_windows(rc, timedelta(hours=3), T0 - timedelta(hours=3), [s.created for s in steady],
                                  count(steady), 10, pool=steady)
    assert spans[0][1] == now and all(b[1] < a[0] for a, b in zip(spans, spans[1:]))   # latest first, none overlap
    assert len(spans) >= 35 and len(calls) == len(spans)
    calls.clear()
    slow = [refused(25 * k) for k in range(12 * 24)]         # too few in any window: nothing is counted at all
    assert rules._judged_windows(rc, timedelta(hours=3), T0 - timedelta(hours=3), [s.created for s in slow],
                                 count(slow), 10, pool=slow) == [] and calls == []
