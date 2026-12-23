"""An alert's fields belong to the verdict it shows. When a newer verdict is taken over - a later finding of the same
alert that scores as high or higher, or a reassessment - its fields are the new finding's: a line of the old verdict the
new one no longer carries goes with it (a spray that "got in" no longer says it was the person's own wrong password).
What the alert store wrote itself - a response on record, a correlation, a note, why it was closed - stays: no finding
carries it. A lower finding still changes nothing of the explanation (tests/test_alerts.py)."""
import json
from datetime import timedelta

import pytest

from conftest import T0
from radar import correlation, quiet
from radar.alerts import (ENDED_NOTES, KEPT_FIELDS, MERGED_KEY_FIELD, OUT_OF_FIELD, PUT_BACK_FIELD, REOPENED_FIELD,
                          TOLD_FIELD, AlertCenter)
from radar.chains import ATTACKER_ADDRESS_FIELD
from radar.plugin_api import Finding, Severity
from radar.plugins.signin_threats.rules import OWN_RETRY_FIELD
from radar.store import Store
from test_slow_spray_got_in import PASSWORD_ONLY, campaign, typo_then
from test_slow_spray_responses import break_in, response, spray, spray_alert

ANNA, BEN, CARL = "anna@contoso.com", "ben@contoso.com", "carl@contoso.com"


def center():
    return AlertCenter(Store(":memory:"))


def verdict(score, fields, key="session|anna", rule="session_theft", title="Possible session token theft: anna", **kw):
    sev = Severity.HIGH if score >= 70 else Severity.MEDIUM if score >= 45 else Severity.LOW
    return Finding(key=key, rule_id=rule, severity=sev, score=score, title=title, occurred_at=T0,
                   factors=[(score, f"rated {score}")], subjects=kw.pop("subjects", [ANNA]), fields=fields, **kw)


def only(c, key="session|anna"):
    return next(a for a in c.recent() if a.key == key)


def write_fields(c, alert, fields):
    """What the alert store wrote into the alert itself (as the store does: straight into the stored row)."""
    c._store.execute("UPDATE alerts SET fields=? WHERE id=?", (json.dumps(fields), alert.id))


# ============================================================ the new verdict's fields, nothing of the old one
def test_a_spray_that_got_in_no_longer_says_it_was_the_persons_own_wrong_password(history):
    people, attempts = campaign(history, sprayed=10)
    c = center()
    first = spray(history, attempts + typo_then(people[10], (420, PASSWORD_ONLY)))[0]
    c.ingest("signin_threats", [first])
    assert spray_alert(c).fields[OWN_RETRY_FIELD] == "user11@contoso.com (without MFA)"
    # the next scan: the same account signed in from the address of another account's wrong password - it got in
    later = spray(history, [break_in(people, 10, 800, "192.0.2.3"), attempts[-1]])[0]
    assert later.score > first.score and later.fields["Got in"] == "user11@contoso.com"
    assert OWN_RETRY_FIELD not in later.fields
    c.ingest("signin_threats", [later])
    alert = spray_alert(c)
    assert alert.title == later.title and alert.fields == later.fields     # nothing of the first verdict is left over


@pytest.mark.parametrize("score", [60, 75])
def test_a_later_verdict_as_high_or_higher_takes_its_own_fields_only(score):
    c = center()
    c.ingest("p", [verdict(60, {"User": ANNA, "Replayed from": "203.0.113.9", "Risk score": "60/100"})])
    c.ingest("p", [verdict(score, {"User": ANNA, "Risk score": f"{score}/100", "Session ID": "S1"})])
    assert only(c).fields == {"User": ANNA, "Risk score": f"{score}/100", "Session ID": "S1"}


def test_a_lower_verdict_still_leaves_the_explanation_alone():
    c = center()
    c.ingest("p", [verdict(80, {"User": ANNA, "Replayed from": "203.0.113.9"})])
    c.ingest("p", [verdict(40, {"User": ANNA, "Session ID": "S1"})])
    assert only(c).fields == {"User": ANNA, "Replayed from": "203.0.113.9"}


def test_a_reassessment_takes_the_new_fields():
    c = center()
    c.ingest("p", [verdict(90, {"User": ANNA, "Replayed from": "203.0.113.9", "Risk score": "90/100"})])
    _before, after = c.replace_assessment(verdict(50, {"User": ANNA, "Risk score": "50/100"}))
    assert after.fields == {"User": ANNA, "Risk score": "50/100"}


# ============================================================ what the store wrote itself stays
def test_the_response_on_record_stays_with_the_new_verdict_after_its_fields():
    c = center()
    c.ingest("p", [verdict(80, {"User": ANNA, "Replayed from": "203.0.113.9", "Risk score": "80/100"})])
    c.ingest("directory_audit", [response("sessions_revoked", ANNA, 60)])
    assert only(c).fields["Response"].startswith("Sessions revoked ")
    c.ingest("p", [verdict(85, {"User": ANNA, "Risk score": "85/100"})])
    alert = only(c)
    assert list(alert.fields) == ["User", "Risk score", "Response"] and alert.fields["Response"].startswith("Sessions revoked ")
    _before, after = c.replace_assessment(verdict(50, {"User": ANNA, "Risk score": "50/100"}))
    assert list(after.fields) == ["User", "Risk score", "Response"] and after.fields["Response"].startswith("Sessions revoked ")


def test_a_correlation_stays_with_the_new_verdict_of_both():
    c = center()
    invite = Finding(key="guest|g1", rule_id="guest_invites", severity=Severity.MEDIUM, score=65, signal="guest_invite",
                     title=f"Guest invited by {ANNA}: jane.doe1@example.net", occurred_at=T0 - timedelta(days=1),
                     factors=[(65, "Invited what looks like their own private mailbox")],
                     subjects=[ANNA, "jane.doe1@example.net"], fields={"Invited by": ANNA})
    c.ingest("directory_audit", [invite])
    c.ingest("p", [verdict(60, {"User": ANNA, "Replayed from": "203.0.113.9"})])
    assert "Guest invited by" in only(c).fields["Related signals"]
    assert "Possible session token theft" in only(c, "guest|g1").fields["Correlated with"]
    c.ingest("p", [verdict(70, {"User": ANNA, "Session ID": "S1"})])
    assert list(only(c).fields) == ["User", "Session ID", "Related signals"]
    c.ingest("directory_audit", [Finding(**{**invite.__dict__, "score": 95, "fields": {"Invited by": ANNA, "Guest": "x"}})])
    assert "Possible session token theft" in only(c, "guest|g1").fields["Correlated with"]


@pytest.mark.parametrize("name", sorted(set(KEPT_FIELDS) - {"Response", "Correlated with", quiet.NOTE_FIELD}
                                         - set(ENDED_NOTES)))
def test_what_the_store_wrote_itself_is_kept_after_the_new_fields(name):
    # (a response and a correlation are worked out afresh with every scan, the note of a rule switched off goes when
    # the rule is no longer off: the tests above and tests/test_quiet.py)
    c = center()
    c.ingest("p", [verdict(60, {"User": ANNA, "Replayed from": "203.0.113.9"})])
    write_fields(c, only(c), {**only(c).fields, name: "written by the store"})
    # (as high or higher, at the level it had: one that comes back rated worse no longer says what it came back for
    # before - tests/test_one_assignment_once.py)
    c.ingest("p", [verdict(65, {"User": ANNA, "Session ID": "S1"})])
    assert only(c).fields == {"User": ANNA, "Session ID": "S1", name: "written by the store"}
    _before, after = c.replace_assessment(verdict(50, {"User": ANNA}))
    assert after.fields == {"User": ANNA, name: "written by the store"}


@pytest.mark.parametrize("name", ENDED_NOTES)
def test_why_an_alert_left_the_reminders_is_kept_after_the_new_fields_while_it_stays_out_of_them(name):
    # (once it is a reminder again the note goes: it is no longer true - tests/test_open_again.py)
    c = center()
    c.ingest("p", [verdict(30, {"User": ANNA, "Replayed from": "203.0.113.9"})], min_severity=Severity.MEDIUM)
    write_fields(c, only(c), {**only(c).fields, name: "written by the store"})
    c._store.execute("UPDATE alerts SET status=? WHERE id=?", ("dismissed" if name == "Closed" else "muted", only(c).id))
    c.ingest("p", [verdict(40, {"User": ANNA, "Session ID": "S1"})], min_severity=Severity.MEDIUM)
    assert only(c).status in ("dismissed", "muted")
    assert only(c).fields == {"User": ANNA, "Session ID": "S1", name: "written by the store"}


def test_the_kept_set_names_every_field_the_store_writes():
    assert set(KEPT_FIELDS) == {"Response", "Correlated with", "Related signals", "Related alerts", quiet.NOTE_FIELD,
                                REOPENED_FIELD, "Merged into", MERGED_KEY_FIELD, OUT_OF_FIELD, "Reassessed", "Closed",
                                ATTACKER_ADDRESS_FIELD, TOLD_FIELD, PUT_BACK_FIELD}


def test_a_known_attacker_address_stays_until_a_new_verdict_names_its_own():
    # it describes what the alert's evidence holds (which is collected over the scans): a later scan that saw only
    # the sign-ins of its own window names none
    c = center()
    c.ingest("p", [verdict(60, {"User": ANNA, ATTACKER_ADDRESS_FIELD: "203.0.113.9 - a stolen session"})])
    c.ingest("p", [verdict(70, {"User": ANNA, "Session ID": "S1"})])
    assert only(c).fields == {"User": ANNA, "Session ID": "S1", ATTACKER_ADDRESS_FIELD: "203.0.113.9 - a stolen session"}
    c.ingest("p", [verdict(80, {"User": ANNA, ATTACKER_ADDRESS_FIELD: "198.51.100.7 - a phishing proxy"})])
    assert only(c).fields == {"User": ANNA, ATTACKER_ADDRESS_FIELD: "198.51.100.7 - a phishing proxy"}


# ============================================================ the accounts to secure follow the new verdict
def spray_verdict(score, secure=None):
    return verdict(score, {"Accounts": f"{ANNA}, {BEN}, {CARL}", **({correlation.SECURE_FIELD: secure} if secure else {})},
                   key="slowspray|tenant|2026-11-09", rule="slow_spray", subjects=[ANNA, BEN, CARL],
                   title="Slow password spray across the organisation: 3 accounts - an account got past the password")


def test_a_response_counts_for_the_accounts_the_new_verdict_names_to_secure():
    c = center()
    c.ingest("p", [spray_verdict(80, ANNA)])
    c.ingest("directory_audit", [response("password_reset", ANNA, 60)])
    assert only(c, "slowspray|tenant|2026-11-09").score == 65
    c.ingest("p", [spray_verdict(80, BEN)])                                  # now somebody else is to secure
    alert = only(c, "slowspray|tenant|2026-11-09")
    assert alert.score == 80 and alert.fields[correlation.SECURE_FIELD] == BEN and "Response" not in alert.fields
    c.ingest("directory_audit", [response("password_reset", BEN, 70)])
    assert only(c, "slowspray|tenant|2026-11-09").score == 65


def test_a_new_verdict_without_accounts_to_secure_is_answered_by_what_was_done_about_all():
    c = center()
    c.ingest("p", [spray_verdict(80, ANNA)])
    c.ingest("directory_audit", [response("password_reset", ANNA, 60)])
    assert only(c, "slowspray|tenant|2026-11-09").score == 65
    c.ingest("p", [spray_verdict(80)])
    alert = only(c, "slowspray|tenant|2026-11-09")
    assert correlation.SECURE_FIELD not in alert.fields                      # not the old verdict's accounts
    assert alert.score == 80 and "Response" not in alert.fields              # one account's reset: not all of them
    _before, after = c.replace_assessment(spray_verdict(70, ANNA))
    assert after.fields[correlation.SECURE_FIELD] == ANNA and after.score == 70 - 15
