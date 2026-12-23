"""An alert that follows on from an earlier step (radar.ties) shows what the tie made of it. When its rule then rates
it higher by itself and it shows exactly what it showed - level, score and title -, there is nothing else to see: a
dismissed High 100 alert whose rule goes from 75 to 100 under a tie that had made 100 of it already does not come
back ten minutes after the dismissal. Whatever it shows otherwise - a higher score, another title - it comes back as
before, by its rule's own rating (what it showed may hold points nobody was told of:
test_tied_alert_however_the_scans_fell). Without a tie nothing changes."""
from dataclasses import replace

import pytest

from radar.alerts import ACTIVE, DISMISSED, SNOOZED, WORSE_BY, AlertCenter  # noqa: F401
from radar.plugin_api import Severity
from test_ties_store import NOW, aitm, by_key, center, later, tie_lines


def told(ac, found, **kw):
    return [a.key for a in ac.ingest("signin_threats", found, now=NOW, **kw)]


def tied(own, earlier, status=DISMISSED):
    """The later alert rated ``own`` by its rule, tied to an AiTM sign-in rated ``earlier``; seen, then ``status``."""
    ac = center()
    told(ac, [aitm(earlier), later(own)])
    alert = by_key(ac)["later"]
    assert tie_lines(alert)
    ac.mark_seen([alert.id])
    if status == DISMISSED:
        ac.dismiss([alert.id])
    elif status == SNOOZED:
        ac.snooze([alert.id], 240, now=NOW)
    assert by_key(ac)["later"].status == status
    return ac, alert.score, alert.severity


@pytest.mark.parametrize("status", [DISMISSED, SNOOZED, ACTIVE])
def test_a_high_alert_a_tie_took_to_100_does_not_come_back_when_its_rule_reaches_100_by_itself(status):
    ac, shown, level = tied(75, 90, status)
    assert (shown, level) == (100, Severity.HIGH)
    assert told(ac, [later(100)]) == []
    alert = by_key(ac)["later"]
    assert alert.status == status and alert.score == 100
    assert alert.seen or status != ACTIVE


def test_it_is_the_same_whichever_scan_reads_it_again():
    ac, _shown, _level = tied(75, 90)
    for _ in range(3):
        assert told(ac, [later(100)]) == []
    assert by_key(ac)["later"].status == DISMISSED


def test_a_high_alert_that_shows_ten_points_more_than_it_showed_with_its_tie_comes_back():
    ac, shown, _level = tied(70, 60)
    assert 70 < shown <= 100 - WORSE_BY, shown
    assert told(ac, [later(100)]) == ["later"]
    alert = by_key(ac)["later"]
    assert alert.status == ACTIVE and alert.score == 100 and not alert.seen


def test_a_medium_alert_a_tie_took_to_high_does_not_come_back_while_it_shows_what_it_showed():
    ac, shown, level = tied(50, 80)
    assert level == Severity.HIGH and 50 < shown < 100
    # its rule says High now, by itself no more than it showed: with the tie it shows what it showed
    assert told(ac, [later(max(70, shown - 30))]) == []
    after = by_key(ac)["later"]
    assert after.status == DISMISSED and after.score == shown


def test_an_alert_without_a_tie_comes_back_as_before():
    ac = center()
    told(ac, [later(75, keys=[])])
    alert = by_key(ac)["later"]
    assert not tie_lines(alert)
    ac.dismiss([alert.id])
    assert told(ac, [later(100, keys=[])]) == ["later"]
    assert by_key(ac)["later"].status == ACTIVE


def test_another_title_is_something_else_to_see():
    ac, _shown, _level = tied(75, 90)
    assert told(ac, [replace(later(100), title="got past the password")]) == ["later"]
    assert by_key(ac)["later"].status == ACTIVE
