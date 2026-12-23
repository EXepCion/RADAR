"""A slow password spray: who got past the password - the campaign, or the person putting a typo right later.

A person on an address new to them mistypes the password and signs in correctly from there later than put_right allows:
the typo counts towards the campaign, and their own later sign-in comes from one of "the campaign's addresses". Only
what ties a sign-in to the campaign rather than to the person makes it a break-in: an address or a network a wrong
password of ANOTHER account came from, or an attack tool. What comes only from where the account's own wrong password
came from is said as what it is: with MFA most likely the person, without MFA either reading."""
import pytest

from conftest import make_signin
from radar import chains
from radar.plugin_api import Severity
from radar.plugins.signin_threats import rules
from test_signin_review import guess, spray, staff

OWN_PLACE = "Signed in where their own wrong password came from"
HOTEL = dict(ip="203.0.113.40", asn=64640, country="US", city="Boston", os="Windows10", browser="Edge 140.0")
WITH_MFA = dict(auth_requirement="multiFactorAuthentication", auth_methods=["Password", "Mobile app notification"],
                password_ok=True)
PASSWORD_ONLY = dict(auth_requirement="singleFactorAuthentication", auth_methods=["Password"], password_ok=True)
TOOL = "python-requests/2.31.0"
CAMPAIGN = ("{n} accounts got a wrong password across the organisation, each from an address foreign to it: {n} "
            "attempts from {n} addresses on {n} networks within 24 h")
ROTATING = "About one attempt per address: rotating proxies"


def campaign(history, sprayed=9, **kw):
    """``sprayed`` accounts guessed at once each (192.0.2.n on network 64600+n), and one more account: the person."""
    people = staff(history, sprayed + 1)
    return people, [guess(90 * n, who, n, **kw) for n, who in enumerate(people[:sprayed])]


def typo_then(person, *later):
    """The person's wrong password from the hotel (05:00), and what they did from there later (minute, details)."""
    return [make_signin(300, **person, **HOTEL, error_code=50126)] + [
        make_signin(minute, **person, **HOTEL, **kw) for minute, kw in later]


def factors_naming(f, upn):
    return [(p, r) for p, r in f.factors if upn in r]


# ============================================================ the person's own later sign-in
def test_the_persons_own_later_sign_in_with_mfa_is_no_break_in(history):
    people, attempts = campaign(history)
    mine = typo_then(people[9], (420, WITH_MFA))                        # two hours after the typo, with MFA
    f = spray(history, attempts + mine)[0]
    assert f.title == "Slow password spray across the organisation: 10 accounts"   # the typo still counts
    assert "user10@contoso.com" in f.subjects
    assert (f.score, f.severity) == (45 + 5, Severity.MEDIUM)                  # was 80, High: "taken over"
    assert "Got in" not in f.fields and f.fields[OWN_PLACE] == "user10@contoso.com (with MFA)"
    assert "got past the password" not in f.title + f.summary and "taken over" not in f.recommendation
    [(points, reason)] = factors_naming(f, "user10@contoso.com")
    assert points == 0 and "most likely the person" in reason and "not counted as a break-in" in reason
    assert "Ask user10@contoso.com" in f.recommendation
    assert mine[1].id in {r["Sign-in ID"] for r in f.evidence}
    assert chains.stage_of(f.rule_id, f.factors) == 1


def test_the_persons_own_later_sign_in_without_mfa_weighs_but_alone_stays_medium(history):
    people, attempts = campaign(history)
    f = spray(history, attempts + typo_then(people[9], (420, PASSWORD_ONLY)))[0]
    assert (f.score, f.severity) == (45 + 5 + 15, Severity.MEDIUM)             # was 80, High
    assert "Got in" not in f.fields and f.fields[OWN_PLACE] == "user10@contoso.com (without MFA)"
    assert "got past the password" not in f.title + f.summary and f.title.endswith("10 accounts - a sign-in to check")
    assert "taken over" not in f.recommendation and "Ask user10@contoso.com" in f.recommendation
    [(points, reason)] = factors_naming(f, "user10@contoso.com")
    assert points == 15 and "typo" in reason and "guess that worked" in reason      # both readings, in plain words
    assert chains.stage_of(f.rule_id, f.factors) == 1                         # no proven break-in for the chains


@pytest.mark.parametrize("later, score, cap", [
    (None, 69, "Nobody got past the password: Medium at most"),                          # as before
    (WITH_MFA, 69, "Nothing tied to the campaign got past the password: Medium at most"),
    (PASSWORD_ONLY, 45 + 5 + 10 + 10 + 15, None),                                          # was 100
])
def test_with_the_campaigns_own_evidence_only_the_sign_in_without_mfa_makes_it_high(history, later, score, cap):
    people, attempts = campaign(history, user_agent=TOOL, risk_during="medium")    # 45 + 5 + 10 + 10 = 70
    f = spray(history, attempts + typo_then(people[9], *([(420, later)] if later else [])))[0]
    assert f.score == score and f.severity == (Severity.HIGH if score >= 70 else Severity.MEDIUM)
    assert [r for p, r in f.factors if p < 0] == ([cap] if cap else [])
    assert "Got in" not in f.fields and "got past the password" not in f.title and "taken over" not in f.recommendation
    assert (OWN_PLACE in f.fields) == bool(later)


@pytest.mark.parametrize("code", [50074, 53003])
def test_the_right_password_stopped_after_it_with_nothing_completed_weighs_like_one_without_mfa(history, code):
    # the password was right from the person's hotel and nothing completed the sign-in from there: the person who gave
    # up or whom Conditional Access stopped on a private laptop - or a guesser who now knows the password
    people, attempts = campaign(history)
    f = spray(history, attempts + typo_then(people[9], (420, dict(error_code=code))))[0]
    assert (f.score, f.severity) == (45 + 5 + 15, Severity.MEDIUM)             # was 80, High
    assert f.fields[OWN_PLACE] == "user10@contoso.com (right password, stopped after it)" and "Got in" not in f.fields


def test_mfa_asked_for_and_then_done_is_the_person(history):
    # (Entra logs "MFA required" first and the completed sign-in a moment later: the person did the MFA)
    people, attempts = campaign(history)
    f = spray(history, attempts + typo_then(people[9], (420, dict(error_code=50074)), (421, WITH_MFA)))[0]
    assert (f.score, f.severity) == (45 + 5, Severity.MEDIUM)                  # was 80, High
    assert f.fields[OWN_PLACE] == "user10@contoso.com (with MFA)"


def test_another_address_of_a_network_only_its_own_wrong_password_came_from_is_no_tie_either(history):
    # a new home line hands out another address the next morning; a hotel has several; nobody here uses either
    people, attempts = campaign(history, sprayed=10)
    later = make_signin(800, **people[4], ip="192.0.2.150", asn=64604, country="US", city="Ashburn", **PASSWORD_ONLY)
    f = spray(history, attempts + [later])[0]
    assert (f.score, f.severity) == (45 + 5 + 15, Severity.MEDIUM)             # was 80, High
    assert f.fields[OWN_PLACE] == "user5@contoso.com (without MFA)" and "Got in" not in f.fields


# ============================================================ tied to the campaign: as before
def test_a_sign_in_from_the_address_of_another_accounts_wrong_password_got_in_as_before(history):
    people, attempts = campaign(history, sprayed=10)
    got_in = make_signin(800, **people[4], ip="192.0.2.3", asn=64603, country="US", city="Ashburn", **WITH_MFA)
    f = spray(history, attempts + [got_in])[0]
    assert (f.score, f.severity) == (45 + 5 + 30, Severity.HIGH)               # as before (MFA or not)
    assert f.factors == [(45, CAMPAIGN.format(n=10)), (5, ROTATING), (30, "1 account got past the password from the "
                                                                          "campaign's addresses or networks: "
                                                                          "user5@contoso.com")]
    assert f.title == "Slow password spray across the organisation: 10 accounts - an account got past the password"
    assert f.summary.endswith(" user5@contoso.com got past the password from its addresses or networks!")
    assert f.recommendation.startswith("Treat the accounts that got past the password as taken over")
    assert f.fields["Got in"] == "user5@contoso.com" and OWN_PLACE not in f.fields
    assert chains.stage_of(f.rule_id, f.factors) == 2


def test_a_sign_in_from_another_address_of_a_network_another_account_was_tried_from_got_in_as_before(history):
    people, attempts = campaign(history, sprayed=10)
    got_in = make_signin(800, **people[4], ip="192.0.2.150", asn=64603, country="US", city="Ashburn")
    f = spray(history, attempts + [got_in])[0]
    assert (f.score, f.severity) == (45 + 5 + 30, Severity.HIGH)               # as before
    assert f.fields["Got in"] == "user5@contoso.com" and OWN_PLACE not in f.fields


def test_an_attack_tool_from_the_accounts_own_failing_address_got_in(history):
    people, attempts = campaign(history)
    f = spray(history, attempts + typo_then(people[9], (420, dict(user_agent=TOOL))))[0]
    assert (f.score, f.severity) == (45 + 5 + 30, Severity.HIGH)               # as before
    assert f.fields["Got in"] == "user10@contoso.com" and OWN_PLACE not in f.fields
    assert "got past the password" in f.title and "taken over" in f.recommendation


def test_an_old_mail_client_is_no_attack_tool(history):
    # (Entra names every legacy sign-in BAV2ROPC: the person's mail app on the hotel's line, once the password is right)
    people, attempts = campaign(history)
    mail = dict(client_app="IMAP4", user_agent="BAV2ROPC", interactive=False, **PASSWORD_ONLY)
    f = spray(history, attempts + typo_then(people[9], (420, mail)))[0]
    assert (f.score, f.severity) == (45 + 5 + 15, Severity.MEDIUM)             # was 80, High
    assert f.fields[OWN_PLACE] == "user10@contoso.com (without MFA)"


# ============================================================ both in one campaign
# (without MFA: weighed only where nobody got in - a break-in makes it High already, and the alert must not come out
# lower once that sign-in turns out tied to the campaign: test_a_sign_in_to_check_that_turns_out_a_break_in_...)
@pytest.mark.parametrize("later, own, score", [(WITH_MFA, "with MFA", 45 + 1 + 5 + 30),
                                               (PASSWORD_ONLY, "without MFA", 45 + 1 + 5 + 30)])
def test_a_break_in_and_the_persons_own_sign_in_are_each_said_once(history, later, own, score):
    people, attempts = campaign(history, sprayed=10)
    got_in = make_signin(800, **people[4], ip="192.0.2.3", asn=64603, country="US", city="Ashburn")
    f = spray(history, attempts + [got_in] + typo_then(people[10], (420, later)))[0]
    assert (f.score, f.severity) == (score, Severity.HIGH)                     # was 81 (both "got in")
    assert f.fields["Got in"] == "user5@contoso.com" and f.fields[OWN_PLACE] == f"user11@contoso.com ({own})"
    assert f.title.count("got past the password") == 1 and "user11" not in f.summary
    taken, ask = f.recommendation.split("Ask ", 1)
    assert "user11" not in taken and "user5@" not in ask and ask.startswith("user11@contoso.com")
    assert not any("user5@" in r and "user11" in r for _, r in f.factors)


def test_a_sign_in_to_check_that_turns_out_a_break_in_names_it_without_the_alert_coming_out_lower(history):
    """user5 got in from the campaign; user11 signed in with the password alone from the hotel its own wrong password
    came from (a sign-in to check). Later another account's wrong password comes from that hotel too: user11's sign-in
    is tied to the campaign - a break-in. The alert names both as got in, and its score is not lower than before (a
    lower one would leave the alert as it was: radar.alerts keeps the higher verdict)."""
    people, attempts = campaign(history, sprayed=10)
    got_in = make_signin(800, **people[4], ip="192.0.2.3", asn=64603, country="US", city="Ashburn")
    first = spray(history, attempts + [got_in] + typo_then(people[10], (420, PASSWORD_ONLY)))[0]
    assert first.fields["Got in"] == "user5@contoso.com" and first.fields[OWN_PLACE] == "user11@contoso.com (without MFA)"
    from_there = make_signin(450, **people[6], **HOTEL, error_code=50126)
    then = spray(history, [from_there])[0]
    assert then.fields["Got in"] == "user11@contoso.com, user5@contoso.com" and OWN_PLACE not in then.fields
    assert then.score >= first.score and then.key == first.key


def test_an_account_that_got_in_from_the_campaign_is_not_named_again_for_its_own_address(history):
    people, attempts = campaign(history, sprayed=10)
    got_in = make_signin(800, **people[4], ip="192.0.2.3", asn=64603, country="US", city="Ashburn")
    own = make_signin(900, **people[4], ip="192.0.2.4", asn=64604, country="US", city="Ashburn", **PASSWORD_ONLY)
    f = spray(history, attempts + [got_in, own])[0]
    assert (f.score, f.fields["Got in"]) == (45 + 5 + 30, "user5@contoso.com") and OWN_PLACE not in f.fields
    assert len(factors_naming(f, "user5@contoso.com")) == 1


# ============================================================ nobody: exactly as before
def test_a_campaign_nobody_got_into_is_reported_as_before(history):
    people, attempts = campaign(history, sprayed=10)
    f = spray(history, attempts)[0]
    assert f.score == 45 + 5 and f.factors == [(45, CAMPAIGN.format(n=10)), (5, ROTATING)]
    assert f.title == "Slow password spray across the organisation: 10 accounts"
    assert f.recommendation.startswith("Make sure every targeted account uses MFA")
    assert f.summary.endswith("together it is one campaign working through the accounts.")
    assert "Got in" not in f.fields and OWN_PLACE not in f.fields
    assert f.key == f"slowspray|tenant|{rules._day(attempts[-1].created)}"
