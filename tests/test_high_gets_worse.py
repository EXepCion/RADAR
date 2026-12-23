"""An alert its rule rates High already can get no higher level - and yet get worse: an attack the alert was raised for
at 70 that then got past the password is reported at 100. Worse is then a score of its rule at least WORSE_BY (10)
higher: a dismissed alert comes back, a snooze ends early, an open one is shown again (marked new) - as for a higher
level - and it is not merged into an alert the user dismissed or snoozed, where nobody would see it. A score that
creeps up by 1, 3 or 5 a scan while a campaign grows brings nothing back. Its own rating counts, not
what a tie, a response or a correlation made of it. Below High nothing changes: a higher score within Low or Medium
brings nothing back, only a higher level does. (Until 1.0.15 such an alert was updated quietly.)"""
import json
from datetime import timedelta

import pytest

from conftest import T0, make_signin
from radar import ties
from radar.alerts import ACTIVE, DISMISSED, MUTED, SNOOZED, WORSE_BY, AlertCenter
from radar.plugin_api import Severity
from radar.plugins.signin_threats import rules
from radar.plugins.signin_threats.rules import RuleContext
from radar.quiet import Quiet
from radar.store import Store
from test_account_context import SCANNER, directory
from test_open_again import ANNA, NOW, by_key, finding
from test_signin_review import guess, staff


def attack(score, **kw):
    return finding("attack", score, **kw)


def told(ac, found, **kw):
    """One scan: the keys of what it announced."""
    return [a.key for a in ac.ingest("signin_threats", found, now=kw.pop("now", NOW), **kw)]


def stored(score, status, ac=None):
    """The alert as its rule rated it first (``score``), seen, then dismissed, snoozed or left open."""
    ac = ac or AlertCenter(Store(":memory:"))
    assert told(ac, [attack(score)]) == ["attack"]
    alert = by_key(ac)["attack"]
    ac.mark_seen([alert.id])
    if status == DISMISSED:
        ac.dismiss([alert.id])
    elif status == SNOOZED:
        ac.snooze([alert.id], 240, now=NOW)
    assert by_key(ac)["attack"].status == status
    return ac


# ------------------------------------------------------------------------------ High: a higher score is worse
def test_a_dismissed_high_alert_whose_rule_rates_it_higher_comes_back_announced():
    ac = stored(70, DISMISSED)
    assert told(ac, [attack(100, title="got past the password")]) == ["attack"]
    alert = by_key(ac)["attack"]
    assert alert.status == ACTIVE and not alert.seen
    assert alert.score == 100 and alert.title == "got past the password"


@pytest.mark.parametrize("score", [70, 65])
def test_a_dismissed_high_alert_read_again_no_worse_stays_dismissed(score):
    ac = stored(70, DISMISSED)
    assert told(ac, [attack(score)]) == []
    assert by_key(ac)["attack"].status == DISMISSED


def test_a_snoozed_high_alert_whose_rule_rates_it_higher_ends_its_snooze():
    ac = stored(70, SNOOZED)
    assert told(ac, [attack(85)]) == ["attack"]
    alert = by_key(ac)["attack"]
    assert alert.status == ACTIVE and alert.snooze_until is None and not alert.seen


def test_a_snoozed_high_alert_read_again_no_worse_stays_snoozed():
    ac = stored(70, SNOOZED)
    assert told(ac, [attack(70)]) == []
    assert by_key(ac)["attack"].status == SNOOZED


@pytest.mark.parametrize("score, again", [(85, True), (70, False)])
def test_an_open_high_alert_whose_rule_rates_it_higher_is_shown_again_marked_new(score, again):
    # (on purpose also one the user has read and left open: it got worse since they read it - it pops up again and the
    #  tray counts it new)
    ac = stored(70, ACTIVE)
    assert told(ac, [attack(score)]) == (["attack"] if again else [])
    alert = by_key(ac)["attack"]
    assert alert.status == ACTIVE and alert.seen is not again and ac.count_unseen() == int(again)


# ------------------------------------------------------------------------------ a real step, not a creep
@pytest.mark.parametrize("status", [DISMISSED, SNOOZED, ACTIVE])
@pytest.mark.parametrize("score, again", [(70 + WORSE_BY, True), (70 + WORSE_BY - 1, False)])
def test_a_high_alert_comes_back_for_a_score_at_least_ten_higher_and_not_for_less(status, score, again):
    assert WORSE_BY == 10
    ac = stored(70, status)
    assert told(ac, [attack(score)]) == (["attack"] if again else [])
    assert by_key(ac)["attack"].status == (ACTIVE if again else status)


@pytest.mark.parametrize("status", [DISMISSED, ACTIVE])
@pytest.mark.parametrize("step", [1, 3, 5])
def test_a_high_score_that_creeps_up_scan_after_scan_never_comes_back(status, step):
    # (the stored score follows each finding up: the creep never adds up to the step - 20 more in steps of 5 is nothing)
    ac = stored(70, status)
    for scan in range(1, 7):
        assert told(ac, [attack(70 + step * scan)]) == []
    assert by_key(ac)["attack"].status == status and by_key(ac)["attack"].score == 70 + step * 6


def test_a_level_rise_of_fewer_than_ten_points_still_brings_it_back():
    ac = stored(65, DISMISSED)                                     # Medium
    assert told(ac, [attack(70)]) == ["attack"]                    # High: 5 more, one level up
    assert by_key(ac)["attack"].status == ACTIVE


def test_a_slow_spray_reaching_one_more_account_each_scan_is_announced_once(history):
    # the real rule: an account got past the password (High), then one more account is tried each scan: +1 each
    people = staff(history, 24)
    first = [guess(30 * n, who, n) for n, who in enumerate(people[:10])]
    got_in = make_signin(300, **people[4], ip="192.0.2.150", asn=64603, country="US", city="Ashburn")
    ac, scores, announced = AlertCenter(Store(":memory:")), [], []
    for k in range(12):
        rows = first + [got_in] if k == 0 else [guess(300 + 30 * k, people[9 + k], 100 + k)]
        history.add(rows)
        # (each scan once its wrong password can no longer be put right: rules.TYPO_PUT_RIGHT)
        found = rules.slow_spray(RuleContext.build(rows, history, {}, T0 + timedelta(minutes=335 + 30 * k)))
        scores += [f.score for f in found]
        announced.append(told(ac, found, now=NOW + timedelta(minutes=30 * k)))
    assert scores == list(range(80, 92)) and all(s >= 70 for s in scores)
    assert [bool(a) for a in announced] == [True] + [False] * 11


def test_an_mfa_excluded_account_three_more_wrong_passwords_a_scan_is_announced_once(history):
    # the real rule: 3 points for each wrong password (at most 25)
    history.add([make_signin(-60 * 24 * d, **SCANNER) for d in range(1, 5)])
    ac, accounts, scores, announced = AlertCenter(Store(":memory:")), directory(), [], []
    for hour in range(1, 6):
        rows = [make_signin((hour - 1) * 60 + 5 + 10 * j, **{**SCANNER, "ip": f"203.0.113.{3 * hour + j}",
                                                             "asn": 64500 + 3 * hour + j, "country": "US",
                                                             "error_code": 50126}) for j in range(3)]
        history.add(rows)
        found = [f for f in rules.mfa_exempt_watch(RuleContext.build(rows, history, {}, T0 + timedelta(hours=hour),
                                                                     accounts=accounts))
                 if f.key.startswith("nomfa-attack|")]
        scores += [f.score for f in found]
        announced.append(told(ac, found, now=NOW + timedelta(hours=hour)))
    assert scores[0] >= 70 and all(0 < b - a < WORSE_BY for a, b in zip(scores, scores[1:]) if b != a)
    assert [bool(a) for a in announced] == [True] + [False] * (len(announced) - 1)


# ------------------------------------------------------------------------------ not hidden by a merge
@pytest.mark.parametrize("host", [DISMISSED, SNOOZED])
def test_a_high_alert_that_got_worse_is_not_merged_into_an_alert_the_user_dismissed_or_snoozed(host):
    # merged into the campaign, which the user then dismissed (or snoozed). Then it got past the password - in a scan that
    # reports the campaign again as it was: merged into what is out of sight, nobody would be told
    ac = stored(70, ACTIVE)
    ac.ingest("signin_threats", [finding("both", 75, supersedes=["attack"])], now=NOW)
    assert by_key(ac)["attack"].status == MUTED
    both = by_key(ac)["both"]
    if host == DISMISSED:
        ac.dismiss([both.id])
    else:
        ac.snooze([both.id], 240, now=NOW)
    assert told(ac, [attack(95, title="got past the password"), finding("both", 75, supersedes=["attack"])]) == ["attack"]
    alert = by_key(ac)["attack"]
    assert alert.status == ACTIVE and not alert.seen and "Merged into" not in alert.fields
    assert by_key(ac)["both"].status == host
    # ... and it stays in the reminders when the next scan reports the campaign once more: an open alert does not
    # leave for one that is out of sight (it would be shown for one scan and gone with the next)
    assert told(ac, [attack(95, title="got past the password"), finding("both", 75, supersedes=["attack"])]) == []
    assert by_key(ac)["attack"].status == ACTIVE and told(ac, [finding("both", 75, supersedes=["attack"])]) == []
    assert by_key(ac)["attack"].status == ACTIVE and "Merged into" not in by_key(ac)["attack"].fields


# ------------------------------------------------------------------------------ below High: only a higher level
@pytest.mark.parametrize("status", [DISMISSED, SNOOZED, ACTIVE])
def test_a_higher_score_within_medium_brings_nothing_back(status):
    ac = stored(50, status)
    assert told(ac, [attack(65)]) == []
    alert = by_key(ac)["attack"]
    assert alert.status == status and alert.seen and alert.score == 65    # (the higher score is its explanation now)


@pytest.mark.parametrize("status", [DISMISSED, SNOOZED])
def test_a_higher_level_still_brings_it_back_as_before(status):
    ac = stored(50, status)
    assert told(ac, [attack(75)]) == ["attack"]
    assert by_key(ac)["attack"].status == ACTIVE


# ------------------------------------------------------------------------------ its own rating
def rated(ac, own, line, points):
    """The alert as a tie or a response left it: its rule's ``own`` score, and the line that raised or lowered it."""
    alert = by_key(ac)["attack"]
    ac._store.execute("UPDATE alerts SET score=?, factors=? WHERE id=?",
                      (own + points, json.dumps([[own, f"rated {own}"], [points, line]]), alert.id))
    return by_key(ac)["attack"]


def test_shown_high_by_a_tie_but_medium_by_its_rule_a_higher_score_within_medium_brings_nothing_back():
    ac = stored(50, DISMISSED)
    alert = rated(ac, 50, f"{ties.TIE_PREFIX}an earlier step (in time)", 25)
    assert alert.severity == Severity.HIGH and alert.base_severity == Severity.MEDIUM
    assert told(ac, [attack(60)]) == []
    assert by_key(ac)["attack"].status == DISMISSED


def test_shown_medium_by_a_response_but_high_by_its_rule_is_judged_by_its_rules_score():
    ac = stored(80, DISMISSED)
    alert = rated(ac, 80, "Response: sessions revoked (example)", -30)
    assert alert.severity == Severity.MEDIUM and alert.base_severity == Severity.HIGH and alert.score == 50
    assert told(ac, [attack(80)]) == []                            # above the 50 shown, not above its rule's 80
    assert by_key(ac)["attack"].status == DISMISSED
    assert told(ac, [attack(90)]) == ["attack"]                    # above its rule's 80: worse
    assert by_key(ac)["attack"].status == ACTIVE


# ------------------------------------------------------------------------------ never
def test_a_signal_never_comes_back_by_its_score():
    ac = AlertCenter(Store(":memory:"))
    assert told(ac, [attack(70, signal="guest_invite")]) == []
    assert told(ac, [attack(100, signal="guest_invite")]) == []
    assert by_key(ac)["attack"].status == MUTED
    # (one that was an alert, dismissed, and is reported as a signal from now on)
    ac = stored(70, DISMISSED)
    assert told(ac, [attack(100, signal="guest_invite")]) == []
    assert by_key(ac)["attack"].status == DISMISSED


@pytest.mark.parametrize("status", [DISMISSED, SNOOZED])
def test_one_the_user_switched_off_for_the_account_never_comes_back_by_its_score(status):
    ac = stored(70, status)
    off = Quiet("distributed_attack", ANNA, NOW + timedelta(days=30), int(Severity.HIGH), NOW - timedelta(days=1))
    assert told(ac, [attack(100)], quiet=[off]) == []
    assert by_key(ac)["attack"].status == status


def test_the_same_finding_above_100_read_again_never_brings_a_dismissed_alert_back():
    """A plugin may send a score past 100 (the built-in rules never do): the store keeps 100, and the same finding read
    again is no higher than that - it brings nothing back, scan after scan."""
    ac = AlertCenter(Store(":memory:"))
    assert told(ac, [finding("attack", 120)]) == ["attack"]
    alert = by_key(ac)["attack"]
    ac.mark_seen([alert.id])
    ac.dismiss([alert.id])
    assert by_key(ac)["attack"].score == 100
    assert [told(ac, [finding("attack", 120)]) for _scan in range(3)] == [[], [], []]
    assert by_key(ac)["attack"].status == DISMISSED
