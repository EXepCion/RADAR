"""The alert store notes why an alert left the reminders: "Merged into" (another alert took its place - and, hidden, that
alert's key), "Reassessed" (an attack chain of an earlier version that no longer held), "Closed" (a Low alert RADAR
closed after a while). When the alert is a reminder again -
it got worse, a response did not end it, the user put it back - those notes are no longer true and go: an alert that
still said "Merged into" would be no step of a story (radar.ties) although it is open. While it stays out of the
reminders, its note stays - also when a later scan updates it. (A merged alert is out as a dismissed one is: it comes
back when it got worse, not when it is read again at the threshold - test_merged_stays.)"""
import json
from datetime import datetime, timedelta, timezone

import pytest

from radar import alerts, linkify, ties
from radar.alerts import ACTIVE, DISMISSED, MUTED, AlertCenter
from radar.plugin_api import Finding, Severity
from radar.store import Store

NOW = datetime.now(timezone.utc)
ANNA = "anna@contoso.com"
ENDED_NOTES = ("Merged into", alerts.MERGED_KEY_FIELD, "Reassessed", "Closed")


def finding(key, score, rule="distributed_attack", days_ago=1.0, **kw):
    sev = Severity.HIGH if score >= 70 else Severity.MEDIUM if score >= 45 else Severity.LOW if score >= 25 else Severity.INFO
    kw.setdefault("fields", {"Account": ANNA})
    kw.setdefault("subjects", [ANNA])
    return Finding(key=key, rule_id=rule, severity=sev, score=score, title=kw.pop("title", f"{rule} ({key})"),
                   occurred_at=NOW - timedelta(days=days_ago), factors=[(score, f"rated {score}")], **kw)


def by_key(ac):
    return {a.key: a for a in ac.recent()}


def merged(ac):
    """'one' is merged into 'both' (the campaign that took its place)."""
    ac.ingest("signin_threats", [finding("one", 50)], now=NOW)
    ac.ingest("signin_threats", [finding("both", 55, supersedes=["one"])], now=NOW)
    one = by_key(ac)["one"]
    assert one.status == MUTED and one.fields["Merged into"] == "distributed_attack (both)"
    return one


def test_the_notes_of_an_ended_state_are_the_ones_the_store_writes():
    assert set(alerts.ENDED_NOTES) == set(ENDED_NOTES) and set(ENDED_NOTES) <= set(alerts.KEPT_FIELDS)
    assert alerts.MERGED_KEY_FIELD.startswith(linkify.HIDDEN_PREFIX)    # (for the store: never shown, never copied)


# ------------------------------------------------------------------------------ open again: the note goes
def test_a_merged_alert_that_comes_back_on_its_own_no_longer_says_it_was_merged():
    ac = AlertCenter(Store(":memory:"))
    merged(ac)
    # something happened on that account: the rule reports it on its own again (the campaign no longer covers it)
    popped = ac.ingest("signin_threats", [finding("one", 80, fields={"Account": ANNA, "Got in": "yes"})], now=NOW)
    one = by_key(ac)["one"]
    assert [a.key for a in popped] == ["one"] and one.status == ACTIVE
    assert "Merged into" not in one.fields and one.fields["Got in"] == "yes"
    assert ties.is_step(one)                                        # a step of a story again


def test_a_low_alert_closed_by_radar_that_gets_worse_no_longer_says_it_was_closed():
    ac = AlertCenter(Store(":memory:"))
    ac.ingest("signin_threats", [finding("low", 30, rule="new_country", days_ago=10)], now=NOW - timedelta(days=10))
    ac.mark_seen([by_key(ac)["low"].id])
    assert ac.close_stale(7, NOW) == 1 and "Closed" in by_key(ac)["low"].fields
    ac.ingest("signin_threats", [finding("low", 75, rule="new_country", days_ago=10)], now=NOW)
    low = by_key(ac)["low"]
    assert low.status == ACTIVE and "Closed" not in low.fields


def test_a_closed_alert_a_response_did_not_end_comes_back_without_its_closing_note():
    ac = AlertCenter(Store(":memory:"))
    began = NOW - timedelta(days=10)
    row = {"Sign-in ID": "x1", "Time": "", "User": ANNA, "Result": "Success",
           "_created": (began + timedelta(minutes=40)).isoformat()}
    ac.ingest("signin_threats", [finding("theft", 40, rule="session_theft", days_ago=10, evidence=[row])], now=began)
    ac.mark_seen([by_key(ac)["theft"].id])
    assert ac.close_stale(7, NOW) == 1 and by_key(ac)["theft"].status == DISMISSED
    # sessions revoked after it began - and it signed in again after that: the response did not end it
    revoked = Finding(key="revoked|anna", rule_id="session_revocations", severity=Severity.INFO, score=0,
                      signal="sessions_revoked", subjects=[ANNA], title=f"Sessions revoked: {ANNA}",
                      occurred_at=began + timedelta(minutes=5), fields={"Account": ANNA, "Initiated by": "helpdesk@contoso.com"})
    ac.ingest("directory_audit", [revoked], now=NOW)
    theft = by_key(ac)["theft"]
    assert theft.status == ACTIVE and "did NOT end it" in theft.fields["Response"]
    assert "Closed" not in theft.fields


def test_a_merged_signal_a_partner_turns_up_for_stays_merged_and_says_so():
    # The reverse of what this test asserted until 1.0.15, on purpose: the partner brought the signal back, without its
    # note. A merged alert is out as a dismissed one is, and a partner does not bring a dismissed signal back either
    # (test_merged_stays).
    ac = AlertCenter(Store(":memory:"))
    invite = finding("guest|g1", 65, rule="guest_invites", fields={"Invited by": ANNA}, signal="guest_invite",
                     title=f"Guest invited by {ANNA}: jane.doe1@example.net", subjects=[ANNA, "jane.doe1@example.net"],
                     days_ago=2)
    ac.ingest("directory_audit", [invite], now=NOW)
    signal = by_key(ac)["guest|g1"]
    fields = {**signal.fields, "Merged into": "an alert that took its place"}   # (as the store left it, once)
    ac._store.execute("UPDATE alerts SET fields=? WHERE id=?", (json.dumps(fields), signal.id))
    ac.ingest("signin_threats", [finding("session|anna", 60, rule="session_theft", fields={"User": ANNA})], now=NOW)
    signal = by_key(ac)["guest|g1"]
    assert signal.status == MUTED and "Correlated with" in signal.fields
    assert signal.fields["Merged into"] == "an alert that took its place"


def test_an_alert_the_user_puts_back_carries_no_closing_note():
    ac = AlertCenter(Store(":memory:"))
    ac.ingest("signin_threats", [finding("low", 30, rule="new_country", days_ago=10)], now=NOW - timedelta(days=10))
    ac.mark_seen([by_key(ac)["low"].id])
    ac.close_stale(7, NOW)
    one = merged(ac)
    assert ac.reactivate([by_key(ac)["low"].id, one.id]) == 2
    alerts = by_key(ac)
    assert alerts["low"].status == ACTIVE and "Closed" not in alerts["low"].fields
    assert alerts["one"].status == ACTIVE and "Merged into" not in alerts["one"].fields


@pytest.mark.parametrize("name", ENDED_NOTES)
def test_an_open_alert_left_with_such_a_note_by_an_earlier_version_loses_it_with_the_next_word_on_it(name):
    ac = AlertCenter(Store(":memory:"))
    ac.ingest("signin_threats", [finding("open", 60)], now=NOW)
    stale = by_key(ac)["open"]
    ac._store.execute("UPDATE alerts SET fields=? WHERE id=?", (json.dumps({**stale.fields, name: "once"}), stale.id))
    ac.ingest("signin_threats", [finding("open", 40)], now=NOW)        # a lower finding: the explanation stays
    assert by_key(ac)["open"].status == ACTIVE and name not in by_key(ac)["open"].fields
    ac._store.execute("UPDATE alerts SET fields=? WHERE id=?", (json.dumps({**stale.fields, name: "once"}), stale.id))
    _before, after = ac.replace_assessment(finding("open", 45))         # a reassessment of an open alert
    assert after.status == ACTIVE and name not in after.fields


# ------------------------------------------------------------------------------ still out: the note stays
def test_a_merged_alert_read_again_at_the_threshold_without_getting_worse_stays_merged_and_says_so():
    # The reverse of what this test asserted until 1.0.15, on purpose: a merged alert read again at the threshold came
    # back - and left again with the next scan that reported the alert in its place. It is out as a dismissed one is: it
    # comes back when its rule rates it higher than it had (test_a_merged_alert_that_comes_back_on_its_own_...), not
    # each time it is read again (test_merged_stays).
    ac = AlertCenter(Store(":memory:"))
    merged(ac)
    assert ac.ingest("signin_threats", [finding("one", 50)], now=NOW) == []
    one = by_key(ac)["one"]
    assert one.status == MUTED and one.fields["Merged into"] == "distributed_attack (both)"


def test_a_merged_alert_read_again_below_the_threshold_stays_merged_and_says_so():
    ac = AlertCenter(Store(":memory:"))
    merged(ac)
    assert ac.ingest("signin_threats", [finding("one", 10)], now=NOW, min_severity=Severity.LOW) == []
    one = by_key(ac)["one"]
    assert one.status == MUTED and one.fields["Merged into"] == "distributed_attack (both)"


def test_a_merged_alert_stays_merged_while_the_alert_in_its_place_is_reported_again():
    ac = AlertCenter(Store(":memory:"))
    merged(ac)
    for _scan in range(2):                                                # the next scans: the campaign, not it
        ac.ingest("signin_threats", [finding("both", 60, supersedes=["one"])], now=NOW)
        one = by_key(ac)["one"]
        assert one.status == MUTED and one.fields["Merged into"] == "distributed_attack (both)"
    # a reassessment (after an update) of the alert in its place does not bring it back either
    ac.replace_assessment(finding("both", 50, supersedes=["one"]))
    assert by_key(ac)["one"].status == MUTED and "Merged into" in by_key(ac)["one"].fields
