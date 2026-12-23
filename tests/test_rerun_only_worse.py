"""The run of the rules after an update confirms an open alert or makes it worse - it never lowers one: judged again
later, an alert is judged with less than the scans had (the sign-in history grows old, a known attacker address is
forgotten a week after its proof). The rescore command still lowers: the user asked for it. Example data only."""
from datetime import datetime, timedelta, timezone

import pytest

from radar.alerts import ACTIVE, AlertCenter
from radar.plugin_api import Finding, Severity
from radar.store import Store

NOW = datetime.now(timezone.utc)
ANNA = "anna@contoso.com"


def sev(score):
    return (Severity.HIGH if score >= 70 else Severity.MEDIUM if score >= 45 else Severity.LOW if score >= 25
            else Severity.INFO)


def finding(score, title="New country: KR", address="203.0.113.245", key="country|anna|KR"):
    return Finding(key=key, rule_id="new_country", severity=sev(score), score=score, title=title,
                   occurred_at=NOW - timedelta(days=1), fields={"Account": ANNA, "IP address": address}, subjects=[ANNA],
                   factors=[(score, f"rated {score}")], evidence=[{"Time": "2026-11-05 10:00:00", "IP address": address}])


def stored(score):
    ac = AlertCenter(Store(":memory:"))
    ac.ingest("signin_threats", [finding(score)], Severity.LOW, now=NOW)
    ac.mark_seen([a.id for a in ac.active()])
    return ac


def dump(ac):
    return [tuple(r) for r in ac._store.query("SELECT * FROM alerts ORDER BY id")]


def test_judged_lower_after_an_update_the_alert_stays_as_the_scans_left_it():
    # the first trip has left the history; the re-run finds only the second, from another address, and rates it lower
    ac = stored(50)
    was, back = dump(ac), []
    before, after = ac.replace_assessment(finding(35, address="203.0.113.246"), Severity.LOW, back=back, only_worse=True)
    assert before == after and dump(ac) == was and back == []
    assert ac.active()[0].fields["IP address"] == "203.0.113.245"


def test_judged_below_the_notification_level_after_an_update_it_is_not_muted():
    ac = stored(70)
    ac.replace_assessment(finding(10), Severity.MEDIUM, only_worse=True)
    alert = ac.active()[0]
    assert (alert.status, alert.score, alert.severity) == (ACTIVE, 70, Severity.HIGH)


def test_judged_the_same_after_an_update_the_newer_explanation_is_taken_and_nothing_is_announced():
    ac = stored(50)
    back = []
    before, after = ac.replace_assessment(finding(50, title="First sign-in from KR"), Severity.LOW, back=back,
                                          only_worse=True)
    assert (before.title, after.title, after.score, after.seen) == ("New country: KR", "First sign-in from KR", 50, True)
    assert back == []


@pytest.mark.parametrize("was, now, told", [(60, 80, True),     # Medium -> High: a higher level
                                            (80, 90, True),     # High, 10 more
                                            (80, 85, False),    # High, a few points: written, not told
                                            (45, 60, False)])   # within Medium: written, not told
def test_judged_worse_after_an_update_it_is_told_as_a_scan_tells_it(was, now, told):
    ac = stored(was)
    back = []
    _before, after = ac.replace_assessment(finding(now), Severity.LOW, back=back, only_worse=True)
    assert after.score == now and after.status == ACTIVE
    assert ([a.key for a in back], after.seen) == (([after.key], False) if told else ([], True))


def test_a_snoozed_alert_judged_worse_after_an_update_stays_snoozed():
    ac = stored(60)
    ac.snooze([ac.active()[0].id], 60)
    back = []
    _before, after = ac.replace_assessment(finding(80), Severity.LOW, back=back, only_worse=True)
    assert (after.status, after.score, back) == ("snoozed", 80, [])


def test_the_rescore_command_still_lowers():
    ac = stored(50)
    before, after = ac.replace_assessment(finding(10), Severity.LOW)
    assert (before.score, after.score, after.status) == (50, 10, "muted")
