"""An alert a tie had raised comes back for getting worse however the scans fell. A tied alert the user saw at High 75
that in ONE scan is rated High by its rule (65 -> 70) and gets a new tie shows High 85 afterwards: 10 points more at
High - announced, as when the same events fall into two scans (then once). And what it showed may hold points nobody
was told of (a tie that raised it by fewer than 10): its rule rating it 10 more than the user saw brings it back.
(Only one that shows exactly what it showed stays as it is: test_tied_alert_nothing_worse_to_see.)"""
from datetime import timedelta

from radar.alerts import ACTIVE, DISMISSED
from radar.plugin_api import Severity
from test_ties_store import ANNA, BEN, NOW, SESSION, by_key, center, finding, k

ATTACKER = "192.0.2.66"


def earlier1():
    """An AiTM sign-in of anna's, Medium 50 on its own, five hours ago: 'later' follows on from it (same session)."""
    return finding("aitm", "aitm_replay", 50, 5, keys=[k("session", SESSION)], title="AiTM sign-in: anna")


def earlier2():
    """Ben's sign-in from a known attacker address, High 75, five hours ago (about another account: no tie in time)."""
    return finding("e2", "aitm_replay", 75, 5, user=BEN, keys=[k("attacker", ATTACKER)], title="AiTM sign-in: ben")


def later(score, attacker=False):
    keys = [k("session", SESSION, source="matched")] + ([k("attacker", ATTACKER)] if attacker else [])
    return finding("later", "sensitive_app", score, 4.5, keys=keys)


def setup():
    ac = center()
    ac.ingest("signin_threats", [earlier1(), earlier2(), later(65)], now=NOW)
    alerts = by_key(ac)
    shown = alerts["later"]
    assert (shown.severity, shown.score) == (Severity.HIGH, 75), shown.factors  # max(65, 50) + 10
    ac.mark_seen([a.id for a in alerts.values()])
    ac.dismiss([a.id for a in alerts.values()])
    return ac


def told(ac, found, minutes):
    return [a.key for a in ac.ingest("signin_threats", found, now=NOW + timedelta(minutes=minutes))]


def test_two_scans_announce_it_once():
    ac = setup()
    assert told(ac, [later(65, attacker=True)], 10) == ["later"]   # the new tie: 75 -> 85
    after = by_key(ac)["later"]
    assert after.status == ACTIVE and after.score == 85
    ac.dismiss([after.id])
    assert told(ac, [later(70, attacker=True)], 20) == []          # its rule says High: still 85
    assert by_key(ac)["later"].score == 85


def in_time_case():
    """'later' (High 75 by its rule, no tie) seen and dismissed; then an earlier step of anna's (High 79) is read: a tie
    in time (+5 bonus) raises it to 84 - 9 points, not worse: it stays dismissed, nobody is told."""
    ac = center()
    plain = finding("later", "sensitive_app", 75, 4.5, keys=[k("address", "203.0.113.40")])
    ac.ingest("signin_threats", [plain], now=NOW)
    first = by_key(ac)["later"]
    assert first.score == 75 and not first.factors[1:], first.factors
    ac.mark_seen([first.id])
    ac.dismiss([first.id])
    step = finding("aitm", "aitm_replay", 79, 5, keys=[k("address", "198.51.100.23")], title="AiTM sign-in: anna")
    assert told(ac, [step], 10) == ["aitm"]
    raised = by_key(ac)["later"]
    assert raised.status == DISMISSED and raised.score == 84, (raised.status, raised.factors)
    return ac


def test_a_rule_that_rates_it_ten_more_than_the_user_was_shown_brings_it_back():
    ac = in_time_case()
    # its rule rates it 85 now (a new kind of evidence): 10 more than it had, 90 with the tie - the user saw 75
    popped = told(ac, [finding("later", "sensitive_app", 85, 4.5, keys=[k("address", "203.0.113.40")])], 20)
    after = by_key(ac)["later"]
    assert after.score == 90
    assert popped == ["later"] and after.status == ACTIVE, (popped, after.status)


def test_control_the_same_events_read_together_announce_it():
    """(passes) the earlier step and the rule's 85 read in one scan: announced - the result depends on the scan cut."""
    ac = center()
    ac.ingest("signin_threats", [finding("later", "sensitive_app", 75, 4.5, keys=[k("address", "203.0.113.40")])], now=NOW)
    first = by_key(ac)["later"]
    ac.mark_seen([first.id])
    ac.dismiss([first.id])
    step = finding("aitm", "aitm_replay", 79, 5, keys=[k("address", "198.51.100.23")], title="AiTM sign-in: anna")
    popped = told(ac, [step, finding("later", "sensitive_app", 85, 4.5, keys=[k("address", "203.0.113.40")])], 10)
    assert sorted(popped) == ["aitm", "later"] and by_key(ac)["later"].score == 90


def test_one_scan_with_the_same_events_announces_it_too():
    ac = setup()
    popped = told(ac, [later(70, attacker=True)], 10)              # its rule says High AND the new tie, together
    after = by_key(ac)["later"]
    assert after.score == 85 and after.severity == Severity.HIGH  # shows 85 - the user saw 75
    assert popped == ["later"] and after.status == ACTIVE, (popped, after.status)
