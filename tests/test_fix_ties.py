"""Ties and scores, as DETECTION.md promises them (radar.ties, the alert store, the story card):

- "nothing shared; it followed within N h" comes only after *password known* - for the account whose password it
  was: a spray or an attacker address that got past the password for one account is no "password known" for the
  accounts it only tried - and never from or to a step whose keys could not be worked out (where it came from is not
  known); a spray names the account it got into by its UPN, also when that sign-in was logged without it;
- what its rule rated below 10 follows on from nothing - also after a response, or a reassessment; what a context
  signal's own rule gave it decides whether it may be correlated and how far along it counts, not what a tie or a
  partner made of it; an alert it follows on from is not its partner as well;
- an application follows on from an alert about the same application (its id), not about another one of its name;
- the points shown always add up to the score - also when a response that did not end it comes on top of a tie, and
  where responses or correlations would take it past 100 or below 0 (a score an earlier version cut there is read as
  its rule gave it) - and a new verdict of an alert's rule is weighed against its own score;
- only Low alerts that did not change close by themselves - not one a response did not end; that a response did not
  end an alert is told once - also when RADAR stopped before it linked the response;
- an alert a new tie made worse comes back, also when RADAR was stopped between writing the tie and rating the alert;
- the housekeeping never deletes what an open reminder stands on: the steps of its story, its correlation partner,
  the responses to it;
- the story card's "Since then" names the responses to the story's accounts and devices - and nothing else.

Made-up data only (contoso.com, documentation addresses, made-up GUIDs)."""
import dataclasses
import json
import sqlite3
from datetime import datetime, timedelta, timezone

import pytest
from conftest import T0, make_signin
from test_fix_app_identity import BOB as APP_ADMIN, EVIL_SP, GRAPH_SP, LEGIT_SP
from test_indicators import ATTACKER as ATTACKER_PLACE, BOB as BOB_ID, CAROL as CAROL_ID, reported_attack, scan
from test_signin_review import spray as review_spray
from test_slow_spray_got_in import WITH_MFA, campaign

from radar import ties
from radar.alerts import ACTIVE, DISMISSED, MUTED, AlertCenter
from radar.correlation import CONTINUED_MARK, REASON_PREFIXES, RESPONSE_PREFIX
from radar.plugin_api import Finding, ProofKey, Severity
from radar.plugins.directory_audit import consent_findings, parse_consent
from radar.plugins.signin_threats.apps import AppSignIn, AppStore, app_findings
from radar.plugins.signin_threats.proofkeys import NOT_WORKED_OUT
from radar.store import SCORES_TO_FIT, TOLD_SINCE, Store
from radar.ui import story

NOW = datetime(2026, 11, 20, 12, 0, tzinfo=timezone.utc)
ANNA, BEN, CAROL = "anna@contoso.com", "ben@contoso.com", "carol@contoso.com"
ADMIN, HELPDESK, JANE = "admin@contoso.com", "helpdesk@contoso.com", "jane.doe@contoso.com"
SESSION = "5f0c2a8e-3333-4b2c-9d3e-00000000000c"
ADMIN_SESSION = "5f0c2a8e-3333-4b2c-9d3e-00000000000d"
PROXY, HOTEL, ELSEWHERE = "203.0.113.40", "203.0.113.61", "198.51.100.23"
ATTACKER = "203.0.113.77"
DEVICE = "0f6c1d2e-3a4b-4c5d-8e9f-00000000d001"           # what the attacker registered in an account
OLD_LAPTOP = "0f6c1d2e-3a4b-4c5d-8e9f-00000000d002"       # an old laptop an admin cleans up: nobody's story
MAIL_HELPER_APP_ID = "11111111-2222-4333-8444-000000000001"


def sev(score):
    return Severity.HIGH if score >= 70 else Severity.MEDIUM if score >= 45 else Severity.LOW if score >= 25 else Severity.INFO


def finding(key, rule, score, hours_ago, user=ANNA, keys=(), **kw):
    return Finding(key=key, rule_id=rule, severity=sev(score), score=score, title=kw.pop("title", f"{rule}: {user}"),
                   occurred_at=NOW - timedelta(hours=hours_ago), fields=kw.pop("fields", {"User": user}),
                   subjects=kw.pop("subjects", [user]), factors=kw.pop("factors", [(score, f"rated {score}")]),
                   keys=list(keys), **kw)


def k(kind, value, source="sign-in", at=None, own=False):
    return ProofKey(kind, value, at, own, source)


def center():
    return AlertCenter(Store(":memory:"))


def by_key(ac):
    return {a.key: a for a in ac.recent()}


def tie_lines(alert):
    return [(p, t) for p, t in alert.factors if t.startswith(ties.TIE_PREFIX)]


def revoked(hours_ago, user=ANNA, key="rev"):
    return Finding(key=key, rule_id="session_revocations", severity=Severity.INFO, score=0, signal="sessions_revoked",
                   subjects=[user], title=f"Sessions revoked: {user}", occurred_at=NOW - timedelta(hours=hours_ago),
                   fields={"Account": user, "Initiated by": HELPDESK})


# ======================================================================== in time: only after "password known"
TRIED = [ANNA, BEN] + [f"user{i}@contoso.com" for i in range(10)]


def spray():
    """A slow spray across 12 accounts, eight hours ago, as rules._spray_campaign makes it: every account it tried is
    a subject, anna got past the password - she is the one account to secure."""
    return Finding(
        key="spray", rule_id="slow_spray", severity=Severity.HIGH, score=85,
        title="Slow password spray across the organisation: 12 accounts - an account got past the password",
        occurred_at=NOW - timedelta(hours=8), subjects=list(TRIED),
        fields={"Accounts": ", ".join(TRIED), "Got in": ANNA, "_Accounts to secure": ANNA},
        factors=[(45, "12 accounts got a wrong password across the organisation, each from an address foreign to it"),
                 (10, "Attack-tool fingerprints: python-requests x12"),
                 (30, f"1 account(s) got past the password from the campaign's addresses or networks: {ANNA}")],
        keys=[k("address", f"198.51.100.{i}", at=NOW - timedelta(hours=8)) for i in range(1, 13)])


def new_place(user, score, key=None, address="203.0.113.88", at=None):
    """Three hours after the spray: a sign-in of ``user`` from a new home-provider address (stage 3). Nothing shared."""
    at = at or NOW - timedelta(hours=5)
    return Finding(key=key or user.split("@")[0], rule_id="unfamiliar_signin", severity=sev(score), score=score,
                   title=f"Sign-in from unfamiliar surroundings: {user}", occurred_at=at, subjects=[user],
                   fields={"User": user, "IP address": address}, factors=[(score, "A new address from the home provider")],
                   keys=[k("address", address, at=at)])


def test_a_spray_is_password_known_only_for_the_account_that_got_past_the_password():
    ac = center()
    ac.ingest("signin_threats", [spray(), new_place(BEN, 30), new_place(ANNA, 30, address="203.0.113.89")], now=NOW)
    a = by_key(ac)
    # ben was only tried - his password was wrong: nothing of his follows on in time
    assert ac.ties_of("ben") == [], [(t.kind, t.text) for t in ac.ties_of("ben")]
    assert (a["ben"].score, a["ben"].severity, tie_lines(a["ben"])) == (30, Severity.LOW, [])
    # anna got past the password: her next step does follow on, in time
    assert [(t.earlier_key, t.kind) for t in ac.ties_of("anna")] == [("spray", ties.IN_TIME)]
    assert a["anna"].score == 90                                          # the spray's own 85, + 5


def test_a_logged_only_sign_in_of_an_account_the_spray_only_tried_stays_logged_only():
    ac = center()
    ac.ingest("signin_threats", [spray()], now=NOW)
    popped = ac.ingest("signin_threats", [new_place(BEN, 15)], now=NOW)
    b = by_key(ac)["ben"]
    assert (b.status, b.score, tie_lines(b)) == (MUTED, 15, []) and popped == []


def test_dismissing_the_row_of_an_account_the_spray_only_tried_leaves_the_spray_open():
    ac = center()
    ac.ingest("signin_threats", [spray(), new_place(BEN, 30)], now=NOW)
    ben_row = next(r for r in story.rows(ac) if r.lead.key == "ben")
    assert [m.key for m in ben_row.members] == ["ben"]
    ac.dismiss([m.id for m in ben_row.members])               # (the reminders' Dismiss acts on the row's members)
    assert by_key(ac)["spray"].status == ACTIVE


def hostile(secure=None):
    """Known attacker address used on two more accounts: the password was right for carol (stopped at MFA) - stage 2 -,
    ben was only tried. ``secure``: the accounts to secure, when it names them."""
    fields = {"IP address": ATTACKER, "Accounts": f"{BEN}, {CAROL}", "Risk score": "70/100",
              "Known from": f"a sign-in whose MFA prompt the user reported ({ANNA})"}
    if secure is not None:
        fields["_Accounts to secure"] = secure
    return finding("hostile", "hostile_reuse", 70, 8, BEN, title=f"Known attacker address also used on 2 other account(s): {ATTACKER}",
                   subjects=[BEN, CAROL], fields=fields,
                   factors=[(45, f"Sign-ins from {ATTACKER}, an address used in a sign-in whose MFA prompt the user "
                                 f"reported ({ANNA})"),
                            (5, "2 other accounts were tried from it"),
                            (20, f"The password was right for {CAROL} (stopped at MFA / Conditional Access)")])


@pytest.mark.parametrize("secure", [None, CAROL], ids=["names-no-account-to-secure", "names-carol"])
def test_an_attacker_address_is_password_known_only_for_the_account_it_got_the_password_of(secure):
    ac = center()
    ac.ingest("signin_threats", [hostile(secure), new_place(BEN, 30)], now=NOW)
    assert ac.ties_of("ben") == [] and by_key(ac)["ben"].score == 30


def test_an_attacker_address_that_names_the_account_it_got_the_password_of_ties_that_accounts_next_step():
    ac = center()
    ac.ingest("signin_threats", [hostile(CAROL), new_place(CAROL, 30)], now=NOW)
    assert [(t.earlier_key, t.kind) for t in ac.ties_of("carol")] == [("hostile", ties.IN_TIME)]


def test_the_attacker_address_rule_names_whose_password_it_got_and_only_that_accounts_next_step_follows_on(history):
    """rules.hostile_reuse as a scan makes it: a reported MFA prompt proved the address; from it bob is only tried, the
    password is right for carol (stopped at MFA). Two hours later each signs in from a new home-provider address."""
    reported_attack(history)
    history.add([make_signin(60 * 20, **BOB_ID, **ATTACKER_PLACE, error_code=50126),
                 make_signin(60 * 20 + 5, **CAROL_ID, **ATTACKER_PLACE, error_code=50074)])
    found = scan(history, 60 * 21)[1]
    reuse = {f.rule_id: f for f in found}["hostile_reuse"]
    assert reuse.subjects == ["bob@contoso.com", CAROL] and reuse.fields["_Accounts to secure"] == CAROL
    ac = center()
    ac.ingest("signin_threats", found, now=T0 + timedelta(hours=21))
    at = T0 + timedelta(hours=22)
    ac.ingest("signin_threats", [new_place("bob@contoso.com", 30, "bob-later", "198.51.100.71", at),
                                 new_place(CAROL, 30, "carol-later", "198.51.100.72", at)], now=T0 + timedelta(hours=23))
    assert ac.ties_of("bob-later") == []
    assert [(t.earlier_key, t.kind) for t in ac.ties_of("carol-later")] == [(reuse.key, ties.IN_TIME)]


def unworked(finding_, *keys):
    """``finding_`` as the sign-in plugin stores it when it could not work out its keys: the marker, and only ``keys``."""
    return dataclasses.replace(finding_, keys=[NOT_WORKED_OUT, *keys])


def test_the_marker_is_what_the_store_compares():
    assert NOT_WORKED_OUT.kind == ties.NOT_WORKED_OUT_KIND


def test_a_step_whose_keys_could_not_be_worked_out_follows_on_in_time_from_nothing():
    ac = center()
    ac.ingest("signin_threats", [hostile(CAROL), unworked(new_place(CAROL, 30))], now=NOW)
    assert ac.ties_of("carol") == [] and by_key(ac)["carol"].score == 30
    assert ac.keys_of("carol") == [NOT_WORKED_OUT]                       # stored, and read back, as the plugin made it


def test_a_step_with_the_marker_and_an_address_of_its_own_still_follows_on_in_time():
    """Keys are only ever added: another delivery of the same alert brought the address it came from."""
    ac = center()
    ac.ingest("signin_threats", [hostile(CAROL), unworked(new_place(CAROL, 30))], now=NOW)
    ac.ingest("signin_threats", [new_place(CAROL, 30)], now=NOW)
    assert NOT_WORKED_OUT in ac.keys_of("carol")
    assert [(t.earlier_key, t.kind) for t in ac.ties_of("carol")] == [("hostile", ties.IN_TIME)]


def test_a_step_whose_keys_could_not_be_worked_out_still_follows_on_through_a_shared_trace():
    ac = center()
    aitm = finding("aitm", "aitm_replay", 95, 5, keys=[k("session", SESSION, at=NOW - timedelta(hours=5))])
    b = unworked(finding("b", "sensitive_app", 45, 4.5), k("session", SESSION, "matched", NOW - timedelta(hours=4.5)))
    ac.ingest("signin_threats", [aitm, b], now=NOW)
    assert [(t.earlier_key, t.kind) for t in ac.ties_of("b")] == [("aitm", "session")]


# ======================================================================== below 10, and a signal's own score
def consent(address):
    """anna clicks "Sign in with Microsoft" on a web app: a consent to openid/profile for herself only - its rule gives
    it 0 (as directory_audit makes it: a context signal, logged only)."""
    when = NOW - timedelta(hours=1, minutes=20)
    return Finding(key="consent|Conference Portal|2026-W47", rule_id="consent_grant", severity=Severity.INFO, score=0,
                   signal="app_consent", subjects=[ANNA, "app:conference portal"],
                   title=f"Consent to Conference Portal by {ANNA}", occurred_at=when,
                   fields={"Initiated by": ANNA, "App": "Conference Portal", "Delegated permissions": "openid, profile"},
                   factors=[(5, "Basic sign-in permissions only (openid, profile)"), (-5, "Granted for a single user only")],
                   keys=[k("actor", ANNA, "audit", when), k("address", address, "audit", when)])


def new_country(user=ANNA):
    return finding("country", "new_country", 50, 3, user, keys=[k("address", HOTEL, at=NOW - timedelta(hours=3))],
                   title=f"Sign-in from a new country: {user}", fields={"User": user, "Country": "UY"})


def correlated(alert):
    return [(p, t) for p, t in alert.factors if str(t).startswith(REASON_PREFIXES)]


@pytest.mark.parametrize("address", [HOTEL, ELSEWHERE], ids=["from-the-address-of-the-new-country", "from-elsewhere"])
def test_a_consent_that_only_lets_an_app_sign_somebody_in_stays_logged_only(address):
    ac = center()
    ac.ingest("signin_threats", [new_country()], now=NOW)
    popped = ac.ingest("directory_audit", [consent(address)], now=NOW)
    c = by_key(ac)[consent(address).key]
    assert ac.ties_of(c.key) == [] and correlated(c) == [] and tie_lines(c) == [], c.factors
    assert (c.status, c.score) == (MUTED, 0) and popped == []


@pytest.mark.parametrize("own, tied", [(9, False), (10, True)])
def test_what_its_rule_rated_below_10_follows_on_from_nothing(own, tied):
    """A role switched on at the desk, logged only, from the address of anna's new-country sign-in an hour before."""
    ac = center()
    ac.ingest("signin_threats", [new_country()], now=NOW)
    ac.ingest("directory_audit", [finding("role", "role_activation", own, 2, keys=[k("address", HOTEL, "audit")],
                                          title=f"Role activated: {ANNA}")], now=NOW)
    r = by_key(ac)["role"]
    assert bool(ac.ties_of("role")) is tied
    assert (r.score, r.status) == ((60, ACTIVE) if tied else (own, MUTED))


def test_a_signals_own_score_decides_whether_it_is_correlated_not_what_a_tie_made_of_it():
    """jane invites a guest (a context signal her rule rates 40) from the address of her new-country sign-in: the tie
    raises it to 60. Her account is disabled an hour later - the "leaver" correlation counts from an own score of 50
    only, so it is no leaver's invitation."""
    ac = center()
    ac.ingest("signin_threats", [new_country(JANE)], now=NOW)
    invite = Finding(key="guest|g2", rule_id="guest_invites", severity=Severity.LOW, score=40, signal="guest_invite",
                     title=f"Guest invited by {JANE}: outside2@contoso.com", occurred_at=NOW - timedelta(hours=2),
                     subjects=[JANE, "outside2@contoso.com"], fields={"Invited by": JANE},
                     factors=[(40, "Invited an outside mailbox")], keys=[k("address", HOTEL, "audit")])
    off = Finding(key="off|jane", rule_id="account_state", severity=Severity.INFO, score=0, signal="account_disabled",
                  title=f"Account disabled: {JANE}", occurred_at=NOW - timedelta(hours=1), subjects=[JANE],
                  fields={"Account": JANE, "Initiated by": ADMIN})
    ac.ingest("directory_audit", [invite, off], now=NOW)
    g = by_key(ac)["guest|g2"]
    assert [p for p, _t in tie_lines(g)] == [20]
    assert not any(t.startswith("Inviter's account was disabled") for _p, t in correlated(g)), g.factors


# ======================================================================== the points add up
def answered_but_not_ended():
    """B (Medium 45 on its own) follows on from an AiTM sign-in (95) in the same session: raised to 100. The sessions
    are revoked three hours ago - and B has a successful sign-in an hour ago: the response did not end it (+15)."""
    ac = center()
    aitm = finding("aitm", "aitm_replay", 95, 5, keys=[k("session", SESSION, at=NOW - timedelta(hours=5))],
                   title="AiTM sign-in: anna")
    b = finding("b", "sensitive_app", 45, 4.5,
                keys=[k("session", SESSION, "matched", NOW - timedelta(hours=4.5)),
                      k("address", PROXY, at=NOW - timedelta(hours=4.5))],
                evidence=[{"Sign-in ID": "7d1c0b6e-2222-4c3d-8e9f-0000000000b1", "Time": "x", "User": ANNA,
                           "Result": "Success", "_created": (NOW - timedelta(hours=1)).isoformat()}])
    ac.ingest("signin_threats", [aitm, b], now=NOW)
    ac.ingest("directory_audit", [revoked(3)], now=NOW)
    return ac


def test_a_tie_and_a_response_that_did_not_end_it_add_up_to_the_score():
    ac = answered_but_not_ended()
    b = by_key(ac)["b"]
    assert b.score == 100 and sum(p for p, _t in b.factors) == 100, b.factors
    assert ties.own_score(b.score, b.factors) == 45
    for _scan in range(2):                                    # rated again: the same
        ac.ingest("signin_threats", [finding("b", "sensitive_app", 45, 4.5)], now=NOW)
        again = by_key(ac)["b"]
        assert again.score == 100 and sum(p for p, _t in again.factors) == 100, again.factors


def test_a_step_after_it_is_raised_from_its_own_score():
    ac = answered_but_not_ended()
    # C: a role switched on from the proxy's address two hours ago (stage 5, Low on its own): it shares the address
    # with B only
    c = finding("c", "role_activation", 30, 2, keys=[k("address", PROXY, "audit", NOW - timedelta(hours=2))])
    ac.ingest("signin_threats", [c], now=NOW)
    assert [t.earlier_key for t in ac.ties_of("c")] == ["b"]
    assert by_key(ac)["c"].score == 55                        # B's own 45, + 10


BEGAN = NOW - timedelta(days=9)


def theft(score, went_on=True, title=f"Session used from another place: {ANNA}"):
    """Session theft, nine days ago. ``went_on``: the session signed in again 40 minutes in."""
    rows = [{"Sign-in ID": "5f0c2a8e-0000-4000-8000-000000000001", "Time": "", "User": ANNA, "Result": "Success",
             "IP address": PROXY, "_created": (BEGAN + timedelta(minutes=40)).isoformat()}] if went_on else []
    return Finding(key="theft|anna", rule_id="session_theft", severity=Severity.LOW, score=score, title=title,
                   occurred_at=BEGAN, fields={"Account": ANNA}, subjects=[ANNA], factors=[(score, f"rated {score}")],
                   evidence=rows)


def revoked_in_time():
    """The help desk revoked the sessions 5 minutes in."""
    return Finding(key="revoked|anna", rule_id="session_revocations", severity=Severity.INFO, score=0,
                   signal="sessions_revoked", subjects=[ANNA], title=f"Sessions revoked: {ANNA}",
                   occurred_at=BEGAN + timedelta(minutes=5), fields={"Account": ANNA, "Initiated by": HELPDESK})


@pytest.mark.parametrize("went_on", [True, False], ids=["did-not-end-it", "ended-it"])
def test_a_new_verdict_of_its_rule_is_weighed_against_its_own_score(went_on):
    ac = center()
    ac.ingest("signin_threats", [theft(45, went_on)], now=BEGAN + timedelta(hours=1))
    ac.ingest("directory_audit", [revoked_in_time()], now=BEGAN + timedelta(hours=2))
    answer = 15 if went_on else -15                           # did not end it: +15; ended it: -15
    assert by_key(ac)["theft|anna"].score == 45 + answer
    # judged higher than its own 45: the new explanation, with the response on top again
    ac.ingest("signin_threats", [theft(50, went_on, "Session used from another place (again)")], now=BEGAN + timedelta(hours=3))
    a = by_key(ac)["theft|anna"]
    assert (ties.own_score(a.score, a.factors), a.score, a.title) == (50, 50 + answer, "Session used from another place (again)")
    # judged lower: the higher explanation stays
    ac.ingest("signin_threats", [theft(40, went_on, "lower")], now=BEGAN + timedelta(hours=4))
    a = by_key(ac)["theft|anna"]
    assert (ties.own_score(a.score, a.factors), a.score, a.title) == (50, 50 + answer, "Session used from another place (again)")


# ======================================================================== a response that did not end it
@pytest.mark.parametrize("own", [40, 25], ids=["shown-medium", "shown-low"])
def test_an_alert_a_response_did_not_end_is_not_closed_as_low_and_unchanged(own):
    ac = center()
    ac.ingest("signin_threats", [theft(own)], now=BEGAN + timedelta(hours=1))
    ac.ingest("directory_audit", [revoked_in_time()], now=BEGAN + timedelta(hours=2))
    a = by_key(ac)["theft|anna"]
    assert "did NOT end it" in a.fields["Response"]
    ac.mark_seen([a.id])                                      # the user saw it
    assert ac.close_stale(7, NOW) == 0
    a = by_key(ac)["theft|anna"]
    assert a.status == ACTIVE and "Closed" not in a.fields


def test_that_a_response_did_not_end_an_open_alert_is_told_once():
    ac = center()
    ac.ingest("signin_threats", [theft(40)], now=BEGAN + timedelta(hours=1))
    ac.mark_seen([by_key(ac)["theft|anna"].id])               # open, and seen
    popped = ac.ingest("directory_audit", [revoked_in_time()], now=BEGAN + timedelta(hours=2))
    a = by_key(ac)["theft|anna"]
    assert "theft|anna" in {p.key for p in popped} and not a.seen and a.status == ACTIVE
    ac.mark_seen([a.id])
    # the next scans: the same finding (its explanation taken over again), the same response - told once is enough
    for hour in (3, 4):
        popped = ac.ingest("signin_threats", [theft(40)], now=BEGAN + timedelta(hours=hour))
        popped += ac.ingest("directory_audit", [revoked_in_time()], now=BEGAN + timedelta(hours=hour))
        a = by_key(ac)["theft|anna"]
        assert "theft|anna" not in {p.key for p in popped} and a.seen and "did NOT end it" in a.fields["Response"]


@pytest.mark.parametrize("status", [ACTIVE, DISMISSED])
def test_that_a_response_did_not_end_it_brings_a_high_alert_back_once_however_few_points_it_adds(status):
    # not the rule for "worse" (alerts.WORSE_BY) - a fact of its own, told once for each response: High 95, the
    # sessions revoked, and the session signed in again after that. +15 for it, cut at 100: five points more, no level
    # higher - and yet back with attention (a new tie of five points within High is not: test_ties_store)
    ac = center()
    ac.ingest("signin_threats", [theft(95)], now=BEGAN + timedelta(hours=1))
    a = by_key(ac)["theft|anna"]
    ac.mark_seen([a.id])
    if status == DISMISSED:
        ac.dismiss([a.id])
    popped = ac.ingest("directory_audit", [revoked_in_time()], now=BEGAN + timedelta(hours=2))
    a = by_key(ac)["theft|anna"]
    assert (a.score, a.severity, "did NOT end it" in a.fields["Response"]) == (100, Severity.HIGH, True)
    assert "theft|anna" in {p.key for p in popped} and (a.status, a.seen) == (ACTIVE, False)


def test_a_dismissed_alert_a_response_did_not_end_comes_back_once():
    ac = center()
    ac.ingest("signin_threats", [theft(40)], now=BEGAN + timedelta(hours=1))
    ac.dismiss([by_key(ac)["theft|anna"].id])
    ac.ingest("directory_audit", [revoked_in_time()], now=BEGAN + timedelta(hours=2))
    a = by_key(ac)["theft|anna"]
    assert a.status == ACTIVE
    ac.dismiss([a.id])                                        # dismissed again, with that in view
    for hour in (3, 4):
        ac.ingest("signin_threats", [theft(40)], now=BEGAN + timedelta(hours=hour))
        ac.ingest("directory_audit", [revoked_in_time()], now=BEGAN + timedelta(hours=hour))
        assert by_key(ac)["theft|anna"].status == DISMISSED


# ======================================================================== a stop between the tie and its rating
def test_an_alert_a_new_tie_made_worse_comes_back_also_when_radar_was_stopped_in_between():
    ac = center()
    later = finding("later", "sensitive_app", 35, 4.5, keys=[k("session", SESSION, "matched")])    # Low on its own
    aitm = finding("aitm", "aitm_replay", 80, 5, keys=[k("session", SESSION), k("address", HOTEL)], title="AiTM sign-in: anna")
    ac.ingest("signin_threats", [later], now=NOW)
    ac.dismiss([by_key(ac)["later"].id])

    real = ac._apply_ties

    def closed(*args, **kw):   # what the store says once App.run has closed it under the scan thread
        raise sqlite3.ProgrammingError("Cannot operate on a closed database.")

    ac._apply_ties = closed
    with pytest.raises(sqlite3.ProgrammingError):
        ac.ingest("signin_threats", [aitm], now=NOW + timedelta(minutes=30))   # the earlier step's log comes late
    ac._apply_ties = real
    # stopped between the tie and its rating: neither is written
    a = by_key(ac)["later"]
    assert ac.ties_of("later") == [] and ac.followers_of("aitm") == []
    assert (a.score, a.status, tie_lines(a)) == (35, DISMISSED, [])
    # the scan was not delivered: the next one judges the same sign-ins again and delivers the same findings
    popped = ac.ingest("signin_threats", [aitm], now=NOW + timedelta(minutes=40))
    a = by_key(ac)["later"]
    assert (a.score, a.status, a.seen) == (90, ACTIVE, False) and "later" in {p.key for p in popped}


# ======================================================================== the housekeeping
def test_the_purge_keeps_every_step_of_an_open_alerts_story():
    """A new country (dismissed), a new MFA method from its address (dismissed), a role switched on in that MFA
    change's session (open): the purge keeps the two earlier steps, their ties and what they raise."""
    ac = center()
    country = finding("country", "new_country", 50, 6, keys=[k("address", HOTEL)], title=f"Sign-in from a new country: {ANNA}")
    mfa = finding("mfa", "mfa_change", 50, 5, keys=[k("address", HOTEL, "audit"), k("session", SESSION, "audit")],
                  title=f"MFA method added: {ANNA}")
    role = finding("role", "role_activation", 30, 4, keys=[k("session", SESSION, "audit")], title=f"Role activated: {ANNA}")
    ac.ingest("signin_threats", [country, mfa, role], now=NOW)
    assert [s.alert.key for s in ac.story(by_key(ac)["role"])] == ["country", "mfa", "role"]
    assert ac.ties_of("role")[0].earlier_key == "mfa" and len(ac.ties_of("role")) == 1    # (role: only through mfa)
    ac.dismiss([by_key(ac)["country"].id, by_key(ac)["mfa"].id])

    assert ac.purge(14, now=NOW + timedelta(days=15)) == 0
    assert [s.alert.key for s in ac.story(by_key(ac)["role"])] == ["country", "mfa", "role"]
    ac.ingest("signin_threats", [role], now=NOW + timedelta(days=15))       # its finding stored once more
    r = by_key(ac)["role"]
    assert r.score == 60 and tie_lines(r)                                    # the MFA change's own 50, + 10
    # dealt with: now it all goes
    ac.dismiss([r.id])
    assert ac.purge(14, now=NOW + timedelta(days=30)) == 3


def test_the_purge_keeps_the_partner_of_an_open_signal():
    """A guest invite (a context signal) is a reminder because the inviter's session was stolen the day after. The user
    dismisses the theft; the invite is still open - the purge and the next start leave it so."""
    invite = Finding(key="guest|g1", rule_id="guest_invites", severity=Severity.MEDIUM, score=65, signal="guest_invite",
                     title=f"Guest invited by {JANE}: outside1@contoso.com", occurred_at=NOW,
                     factors=[(65, "Invited what looks like their own private mailbox")],
                     subjects=[JANE, "outside1@contoso.com"], fields={"Invited by": JANE})
    stolen = Finding(key="session|x", rule_id="session_theft", severity=Severity.MEDIUM, score=60,
                     title=f"Possible session token theft: {JANE}", occurred_at=NOW + timedelta(days=1),
                     fields={"User": JANE})
    ac = center()
    ac.ingest("directory_audit", [invite], now=NOW)
    ac.ingest("signin_threats", [stolen], now=NOW + timedelta(days=1))
    assert by_key(ac)["guest|g1"].status == ACTIVE
    ac.dismiss([by_key(ac)["session|x"].id])

    assert ac.purge(14, now=NOW + timedelta(days=16)) == 0
    ac.correlate_all()                                                       # the next start of RADAR
    sig = by_key(ac)["guest|g1"]
    assert sig.status == ACTIVE and sig.fields.get("Correlated with") == stolen.title


def test_the_purge_keeps_the_responses_to_an_open_alert():
    """The sessions were revoked (a response: a context signal, logged only) and the alert is still open: the purge
    and the next start (relink_responses) leave its Response line and the points it took off."""
    ac = center()
    ac.ingest("signin_threats", [finding("theft", "session_theft", 60, 5)], now=NOW)
    ac.ingest("directory_audit", [revoked(4)], now=NOW)
    before = by_key(ac)["theft"]
    assert before.score == 45 and "Sessions revoked" in before.fields["Response"]

    assert ac.purge(14, now=NOW + timedelta(days=15)) == 0
    ac.relink_responses()                                                    # the next start of RADAR
    after = by_key(ac)["theft"]
    assert (after.score, after.fields.get("Response")) == (before.score, before.fields["Response"])


# ======================================================================== "Since then" on the story card
def removed(key, device_id, name, hours_ago):
    """As directory_audit makes it: about the device - it names no account, so the store files it under the admin who
    removed it (correlation.subjects_from: "Initiated by")."""
    return Finding(key=key, rule_id="device_registration", severity=Severity.INFO, score=0, signal="device_removed",
                   subjects=[], title=f"Device removed: {name}", occurred_at=NOW - timedelta(hours=hours_ago),
                   fields={"Device": name, "_Device ID": device_id, "Initiated by": ADMIN})


def test_since_then_names_the_removal_of_the_device_registered_in_the_story():
    ac = center()
    proxy = finding("proxy", "aitm_replay", 80, 5, BEN, [k("session", SESSION), k("address", HOTEL)],
                    title=f"Sign-in through a phishing proxy: {BEN}")
    opened = finding("app", "sensitive_app", 35, 4.5, BEN, [k("session", SESSION, "matched")],
                     title=f"Sensitive application opened: {BEN}", fields={"User": BEN, "_Device ID": DEVICE})
    ac.ingest("signin_threats", [proxy, opened], now=NOW)
    ac.ingest("directory_audit", [removed("devdel|1", DEVICE, "PC-0001", 2)], now=NOW)
    later = by_key(ac)["app"]
    assert ac.ties_of("app") and "Device removed" in later.fields["Response"]     # the alert itself knows
    told = story.tell(ac, later)
    assert told.since.startswith("Since then: Device removed: PC-0001, "), told.since


def test_since_then_names_no_other_device_and_no_support_case():
    ac = center()
    proxy = finding("aproxy", "aitm_replay", 80, 5, ADMIN, [k("session", ADMIN_SESSION), k("address", HOTEL)],
                    title=f"Sign-in through a phishing proxy: {ADMIN}")
    role = finding("arole", "role_activation", 50, 4.5, ADMIN, [k("session", ADMIN_SESSION, "matched")],
                   title=f"Admin role activated: {ADMIN}")
    ac.ingest("signin_threats", [proxy, role], now=NOW)
    case = Finding(key="supportcase|1", rule_id="role_assignment", severity=Severity.INFO, score=0,
                   signal="support_case", subjects=[ADMIN], title=f"Microsoft 365 support case opened by {ADMIN}",
                   occurred_at=NOW - timedelta(hours=3), fields={"Initiated by": ADMIN})
    ac.ingest("directory_audit", [removed("devdel|2", OLD_LAPTOP, "OLD-LAPTOP-17", 2), case], now=NOW)
    assert ac.ties_of("arole")
    assert story.tell(ac, by_key(ac)["arole"]).since == story.NONE_SINCE
    # what WAS done about the account is named
    ac.ingest("directory_audit", [revoked(1, ADMIN)], now=NOW)
    assert story.tell(ac, by_key(ac)["arole"]).since.startswith(f"Since then: Sessions revoked: {ADMIN}, ")


# ======================================================================== second look: the points add up at 0 and 100
def logged_only_app(score=5):
    """anna opened a sensitive application two hours ago from the hotel address - its rule rated it 5: logged only."""
    return finding("app", "sensitive_app", score, 2, keys=[k("address", HOTEL, at=NOW - timedelta(hours=2))],
                   title=f"Sensitive application opened: {ANNA}")


def adds_up(alert):
    return sum(p for p, _t in alert.factors) == alert.score


def test_a_response_that_would_take_the_score_below_0_gives_way():
    ac = center()
    ac.ingest("signin_threats", [logged_only_app()], now=NOW)
    ac.ingest("directory_audit", [revoked(1)], now=NOW)
    a = by_key(ac)["app"]
    assert (a.score, adds_up(a), ties.own_score(a.score, a.factors)) == (0, True, 5), a.factors


def test_what_its_rule_rated_below_10_follows_on_from_nothing_also_after_a_response():
    ac = center()
    ac.ingest("signin_threats", [logged_only_app()], now=NOW)
    ac.ingest("directory_audit", [revoked(1)], now=NOW)
    popped = ac.ingest("signin_threats", [new_country()], now=NOW)        # the earlier step's log arrives late
    a = by_key(ac)["app"]
    assert ac.ties_of("app") == [] and (a.status, tie_lines(a)) == (MUTED, []) and "app" not in {p.key for p in popped}


def test_a_response_that_did_not_end_it_gives_way_at_100_and_a_lower_verdict_does_not_replace_the_higher():
    ac = center()
    ac.ingest("signin_threats", [theft(95)], now=BEGAN + timedelta(hours=1))
    ac.ingest("directory_audit", [revoked_in_time()], now=BEGAN + timedelta(hours=2))      # did not end it: +15
    a = by_key(ac)["theft|anna"]
    assert (a.score, adds_up(a), ties.own_score(a.score, a.factors)) == (100, True, 95), a.factors
    ac.ingest("signin_threats", [theft(88, title="lower")], now=BEGAN + timedelta(hours=3))
    a = by_key(ac)["theft|anna"]
    assert a.title != "lower" and (a.score, adds_up(a), ties.own_score(a.score, a.factors)) == (100, True, 95)


def test_a_correlation_that_would_take_a_signal_past_100_gives_way():
    """A guest invite its rule rates 95 (a context signal); the inviter's session is stolen the day after (+15)."""
    invite = Finding(key="guest|g3", rule_id="guest_invites", severity=Severity.HIGH, score=95, signal="guest_invite",
                     title=f"Guest invited by {JANE}: outside3@contoso.com", occurred_at=NOW,
                     factors=[(95, "Invited what looks like their own private mailbox")],
                     subjects=[JANE, "outside3@contoso.com"], fields={"Invited by": JANE})
    stolen = Finding(key="session|y", rule_id="session_theft", severity=Severity.MEDIUM, score=60,
                     title=f"Possible session token theft: {JANE}", occurred_at=NOW + timedelta(days=1),
                     fields={"User": JANE})
    ac = center()
    ac.ingest("directory_audit", [invite], now=NOW)
    ac.ingest("signin_threats", [stolen], now=NOW + timedelta(days=1))
    sig = by_key(ac)["guest|g3"]
    assert correlated(sig) and (sig.score, adds_up(sig), ties.own_score(sig.score, sig.factors)) == (100, True, 95)


def as_an_earlier_version_left_it(path, ratings):
    """radar.db as a version before 1.0.15 left it: the scores cut at 0 and 100, the lines not - and none of this
    version's marks."""
    store = Store(path)
    for key, score, factors in ratings:
        store.execute("UPDATE alerts SET score=?, factors=? WHERE key=?", (score, json.dumps(factors), key))
    store.execute("DELETE FROM kv WHERE namespace='core' AND key=?", (TOLD_SINCE,))
    store.close()


def test_a_score_an_earlier_version_cut_at_0_or_100_is_read_as_its_rule_gave_it(tmp_path):
    path = tmp_path / "radar.db"
    AlertCenter(Store(path)).ingest("signin_threats", [theft(95), logged_only_app()], now=NOW)
    went_on = f"{RESPONSE_PREFIX}the activity {CONTINUED_MARK} - whoever is behind it can still sign in"
    as_an_earlier_version_left_it(path, [
        ("theft|anna", 100, [(95, "rated 95"), (0, f"{RESPONSE_PREFIX}sessions revoked - but it did not end this"),
                             (15, went_on)]),
        ("app", 0, [(5, "rated 5"), (-15, f"{RESPONSE_PREFIX}sessions revoked - sign-ins from before no longer work")])])
    store = Store(path)
    a = by_key(AlertCenter(store))                                       # the first start of this version
    assert [(x.score, adds_up(x), ties.own_score(x.score, x.factors)) for x in (a["theft|anna"], a["app"])] == \
        [(100, True, 95), (0, True, 5)], (a["theft|anna"].factors, a["app"].factors)
    assert [p for p, t in a["theft|anna"].factors if CONTINUED_MARK in t] == [5]
    assert store.kv_get("core", SCORES_TO_FIT) is None                    # once


def test_a_rating_this_version_stored_is_read_as_it_was_stored(tmp_path):
    """A rule that cut its own score (20; its factors say 40), raised to 100 by the AiTM sign-in it follows on from:
    the next start reads its own 20 - not what its factors say."""
    path = tmp_path / "radar.db"
    aitm = finding("aitm", "aitm_replay", 95, 5, keys=[k("session", SESSION, at=NOW - timedelta(hours=5))])
    cut = finding("cut", "sensitive_app", 20, 4.5, keys=[k("session", SESSION, "matched", NOW - timedelta(hours=4.5))],
                  factors=[(40, "A sensitive application"), (0, "Rated 20 at most: opened from the office")])
    AlertCenter(Store(path)).ingest("signin_threats", [aitm, cut], now=NOW)
    c = by_key(AlertCenter(Store(path)))["cut"]                         # the next start
    assert (c.score, ties.own_score(c.score, c.factors), [p for p, _t in tie_lines(c)]) == (100, 20, [80])


# ======================================================================== second look: an application by its id
def app_only_consent(sp, when):
    """An admin grants an application called Mail Helper Mail.Read for the whole tenant (app-only): Medium 55."""
    perms = (f"[] => [[Id: abc9, ClientId: {sp}, PrincipalId: , ResourceId: {GRAPH_SP}, ConsentType: AllPrincipals, "
             f"Scope: Mail.Read, CreatedDateTime: , LastModifiedDateTime ]]; ")
    props = [("ConsentContext.IsAdminConsent", True), ("ConsentContext.IsAppOnly", True),
             ("ConsentContext.OnBehalfOfAll", True), ("ConsentAction.Permissions", perms)]
    audit = {"id": "x9", "activityDateTime": when.isoformat().replace("+00:00", "Z"),
             "activityDisplayName": "Consent to application", "category": "ApplicationManagement", "result": "success",
             "initiatedBy": {"user": {"userPrincipalName": APP_ADMIN}}, "correlationId": "c9",
             "targetResources": [{"id": sp, "type": "ServicePrincipal", "displayName": "Mail Helper",
                                  "modifiedProperties": [{"displayName": n, "newValue": f'"{v}"'} for n, v in props]}]}
    out = consent_findings([parse_consent(audit)], [], True, {})
    assert len(out) == 1 and not out[0].signal and out[0].severity == Severity.MEDIUM, out
    return out


def app_from_a_new_country(sp, when):
    """Mail Helper (service principal ``sp``), signing in from Denmark for a week, signs in from Brazil."""
    store = AppStore(sqlite3.connect(":memory:"))
    store.learn([AppSignIn(id=f"l{i}", created=when - timedelta(days=6, hours=3) + timedelta(hours=6 * i), sp_id=sp,
                           app_id=MAIL_HELPER_APP_ID, app="Mail Helper", ip="198.51.100.5", country="DK", key_id="k1")
                 for i in range(20)])
    out = app_findings(store, [AppSignIn(id="l99", created=when, sp_id=sp, app_id=MAIL_HELPER_APP_ID, app="Mail Helper",
                                         ip="203.0.113.50", country="BR", key_id="k1")], when)
    assert len(out) == 1 and out[0].severity == Severity.MEDIUM, out
    return out


@pytest.mark.parametrize("sp, tied", [(LEGIT_SP, False), (EVIL_SP, True)], ids=["another-application", "the-same"])
def test_an_application_follows_on_only_from_an_alert_about_the_same_application_not_its_name(tmp_path, sp, tied):
    when = datetime(2026, 11, 17, 9, 0, tzinfo=timezone.utc)
    ac = AlertCenter(Store(tmp_path / "radar.db"))
    evil = app_only_consent(EVIL_SP, when)                                    # the look-alike gets Mail.Read
    ac.ingest("directory_audit", evil, now=when + timedelta(hours=1))
    signs_in = app_from_a_new_country(sp, when + timedelta(hours=3))
    ac.ingest("signin_threats", signs_in, now=when + timedelta(hours=4))
    assert [t.earlier_key for t in ac.ties_of(signs_in[0].key)] == ([evil[0].key] if tied else [])
    if not tied:                                                              # one Dismiss takes nothing else along
        row = next(r for r in story.rows(ac) if r.lead.key == signs_in[0].key)
        assert [m.key for m in row.members] == [signs_in[0].key]


# ======================================================================== second look: told once, also after a stop
def stored_not_linked(ac):
    """The response stored and not linked to the alert yet - as a scan of 1.0.15 that stopped in between left it (it
    did not write a delivery together; this version stores one whole or not at all)."""
    real, ac._respond_around = ac._respond_around, lambda *args, **kw: []
    ac.ingest("directory_audit", [revoked_in_time()], now=BEGAN + timedelta(hours=2))
    ac._respond_around = real


@pytest.mark.parametrize("how", ["dismissed", "open-and-seen"])
def test_a_response_stored_but_not_linked_is_linked_quietly_at_start_and_told_by_the_scan_that_reads_it_again(
        tmp_path, how):
    store = Store(tmp_path / "radar.db")
    ac = AlertCenter(store)
    ac.ingest("signin_threats", [theft(40)], now=BEGAN + timedelta(hours=1))
    (ac.dismiss if how == "dismissed" else ac.mark_seen)([by_key(ac)["theft|anna"].id])
    stored_not_linked(ac)
    assert "Response" not in by_key(ac)["theft|anna"].fields                 # not linked yet

    ac = AlertCenter(store)                                                   # the next start of RADAR
    ac.relink_responses()                                                     # linked quietly
    a = by_key(ac)["theft|anna"]
    assert "did NOT end it" in a.fields["Response"]
    assert a.status == DISMISSED if how == "dismissed" else (a.status, a.seen) == (ACTIVE, True)
    popped = ac.ingest("directory_audit", [revoked_in_time()], now=BEGAN + timedelta(hours=3))   # read again
    a = by_key(ac)["theft|anna"]
    assert "did NOT end it" in a.fields["Response"] and (a.status, a.seen) == (ACTIVE, False)
    assert "theft|anna" in {p.key for p in popped}
    # told: the starts and scans after it do not tell it again
    (ac.dismiss if how == "dismissed" else ac.mark_seen)([a.id])
    for hour in (4, 5):
        ac = AlertCenter(store)
        ac.relink_responses()
        popped = ac.ingest("directory_audit", [revoked_in_time()], now=BEGAN + timedelta(hours=hour))
        a = by_key(ac)["theft|anna"]
        assert "theft|anna" not in {p.key for p in popped}
        assert a.status == DISMISSED if how == "dismissed" else (a.status, a.seen) == (ACTIVE, True)


def test_what_an_earlier_version_linked_is_not_told_again(tmp_path):
    """The response was linked by a version before this one (it told it then, without the mark)."""
    store = Store(tmp_path / "radar.db")
    ac = AlertCenter(store)
    ac.ingest("signin_threats", [theft(40)], now=BEGAN + timedelta(hours=1))
    ac.dismiss([by_key(ac)["theft|anna"].id])
    real, ac._respond_around = ac._respond_around, lambda *args, **kw: []     # the response stored, not linked yet
    ac.ingest("directory_audit", [revoked_in_time()], now=BEGAN + timedelta(hours=2))
    ac._respond_around = real
    assert "Response" not in by_key(ac)["theft|anna"].fields
    ac.relink_responses()                                                     # linked, no mark: as it left it
    store.kv_set("core", TOLD_SINCE, (BEGAN + timedelta(hours=2, minutes=30)).isoformat())   # this version came after
    popped = AlertCenter(store).ingest("directory_audit", [revoked_in_time()], now=BEGAN + timedelta(hours=3))
    assert by_key(ac)["theft|anna"].status == DISMISSED and popped == []


# ======================================================================== second look: the spray names the UPN
@pytest.mark.parametrize("upn", ["user5@contoso.com", ""], ids=["with-its-upn", "logged-without-its-upn"])
def test_the_account_a_spray_got_into_is_password_known_also_when_its_sign_in_came_without_its_upn(history, tmp_path,
                                                                                                    upn):
    people, attempts = campaign(history, sprayed=10)
    five = people[4]                                                          # user5@contoso.com, user id u5
    got_in = make_signin(800, user_id=five["user_id"], upn=upn, user_name="User Five", ip="192.0.2.3", asn=64603,
                         country="US", city="Ashburn", **WITH_MFA)
    f = review_spray(history, attempts + [got_in])[0]
    assert "got past the password" in f.title and f.fields["_Accounts to secure"] == five["upn"], f.fields
    ac = AlertCenter(Store(tmp_path / "radar.db"))
    ac.ingest("signin_threats", [f], now=T0 + timedelta(hours=23))
    later = new_place(five["upn"], 30, key="five-later", address="198.51.100.71", at=T0 + timedelta(minutes=800 + 180))
    ac.ingest("signin_threats", [later], now=T0 + timedelta(hours=23))
    assert [(t.earlier_key, t.kind) for t in ac.ties_of("five-later")] == [(f.key, ties.IN_TIME)]


# ======================================================================== second look: one earlier alert counts once
def admin_consent():
    """anna grants an app Mail.Read for all users 40 minutes after her new-country sign-in, from the same address: a
    context signal its rule rates 25."""
    when = NOW - timedelta(hours=2, minutes=20)
    return Finding(key="consent|Conference Portal|2026-W47", rule_id="consent_grant", severity=Severity.LOW, score=25,
                   signal="app_consent", subjects=[ANNA, "app:conference portal"],
                   title=f"Consent to Conference Portal by {ANNA}", occurred_at=when,
                   fields={"Initiated by": ANNA, "App": "Conference Portal", "Delegated permissions": "Mail.Read",
                           "For": "all users"},
                   factors=[(25, "Delegated access to user data: Mail.Read")],
                   keys=[k("actor", ANNA, "audit", when), k("address", HOTEL, "audit", when)])


def test_the_alert_a_signal_follows_on_from_is_not_its_partner_too():
    ac = center()
    ac.ingest("signin_threats", [new_country()], now=NOW)
    ac.ingest("directory_audit", [admin_consent()], now=NOW)
    c = by_key(ac)["consent|Conference Portal|2026-W47"]
    assert [t.earlier_key for t in ac.ties_of(c.key)] == ["country"]
    assert (c.score, correlated(c), c.fields.get("Correlated with")) == (60, [], None), c.factors   # 50 + 10, once


# ======================================================================== second look: an earlier step of unknown place
def test_nothing_follows_on_in_time_from_a_step_whose_keys_could_not_be_worked_out():
    ac = center()
    ac.ingest("signin_threats", [unworked(hostile(CAROL)), new_place(CAROL, 30)], now=NOW)
    assert ac.ties_of("carol") == [] and by_key(ac)["carol"].score == 30


def test_an_earlier_step_with_the_marker_and_an_address_of_its_own_still_has_steps_follow_on_in_time():
    ac = center()
    ac.ingest("signin_threats", [unworked(hostile(CAROL), k("address", ATTACKER, at=NOW - timedelta(hours=8))),
                                 new_place(CAROL, 30)], now=NOW)
    assert [(t.earlier_key, t.kind) for t in ac.ties_of("carol")] == [("hostile", ties.IN_TIME)]


# ======================================================================== second look: the reviewer's two suspicions
def test_a_signal_counts_with_the_level_its_rule_gave_it_not_with_its_partners_points():
    """anna's new-country sign-in (Medium) three days ago makes her consent of two hours ago - an app may read her own
    mail - an alert (25 + 25: Medium). A role she switches on now, from yet another address, is Medium too - but her
    consent was Low on its own: nothing follows on in time from it."""
    ac = center()
    ac.ingest("signin_threats", [finding("country", "new_country", 50, 72, keys=[k("address", HOTEL)],
                                         title=f"Sign-in from a new country: {ANNA}")], now=NOW)
    consent = dataclasses.replace(admin_consent(), occurred_at=NOW - timedelta(hours=2),
                                  fields={"Initiated by": ANNA, "App": "Conference Portal",
                                          "Delegated permissions": "Mail.Read", "For": ANNA},
                                  keys=[k("address", ELSEWHERE, "audit")])   # (for herself: she acted on nobody else)
    ac.ingest("directory_audit", [consent], now=NOW)
    c = by_key(ac)[consent.key]
    assert c.status == ACTIVE and c.severity == Severity.MEDIUM and ties.level(c) == Severity.LOW
    ac.ingest("directory_audit", [finding("role", "role_activation", 50, 0.5, keys=[k("address", PROXY, "audit")],
                                          title=f"Role activated: {ANNA}")], now=NOW)
    assert ac.ties_of("role") == []


def test_a_reassessment_that_rates_a_tied_alert_below_10_leaves_it_raised_by_nothing():
    ac = center()
    ac.ingest("signin_threats", [new_country()], now=NOW)
    role = finding("role", "role_activation", 30, 2, keys=[k("address", HOTEL, "audit")], title=f"Role activated: {ANNA}")
    ac.ingest("directory_audit", [role], now=NOW)
    assert by_key(ac)["role"].score == 60                                      # the new country's 50, + 10
    ac.replace_assessment(dataclasses.replace(role, score=5, severity=Severity.INFO, factors=[(5, "rated 5")]))
    r = by_key(ac)["role"]
    assert (r.score, tie_lines(r), r.status) == (5, [], MUTED), r.factors
