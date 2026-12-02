"""Responses to a slow password spray: what was done about the accounts that got past the password.

The alert names every account the campaign tried; what matters is the few that got past the password (and those whose
own sign-in is to check). A response counts for the alert only when every one of those has it - once, not per account;
when only some have it, it is listed with who is done and who is still open, and counts nothing yet. What the other
accounts did - and what was done about them - changes nothing."""
from datetime import timedelta

from conftest import T0, make_signin
from radar import correlation, timefmt
from radar.alerts import AlertCenter
from radar.plugin_api import Finding, Severity
from radar.store import Store
from test_slow_spray_got_in import PASSWORD_ONLY, WITH_MFA, campaign, spray, typo_then


def response(kind, user, minute, key=None):
    return Finding(key=key or f"{kind}|{user}|{minute}", rule_id="session_revocations", severity=Severity.INFO, score=0,
                   signal=kind, subjects=[user], title=f"{kind}: {user}", occurred_at=T0 + timedelta(minutes=minute),
                   fields={"Account": user, "Initiated by": "helpdesk@contoso.com"})


def at(minute):
    return timefmt.stamp_year(T0 + timedelta(minutes=minute))


def break_in(people, who, minute, ip):
    """A sign-in with the password alone from another account's address (192.0.2.n is account n+1's)."""
    n = int(ip.rsplit(".", 1)[1])
    return make_signin(minute, **people[who], ip=ip, asn=64600 + n, country="US", city="Ashburn", **PASSWORD_ONLY)


def stored(history, signins):
    f = spray(history, signins)[0]
    c = AlertCenter(Store(":memory:"))
    c.ingest("signin_threats", [f])
    return c, f


def spray_alert(c):
    return [a for a in c.recent(50) if a.rule_id == "slow_spray"][0]


def responses(alert):
    return [(p, t) for p, t in alert.factors if t.startswith(correlation.RESPONSE_PREFIX)]


def test_the_alert_names_the_accounts_to_secure_in_a_field_nobody_sees(history):
    from radar.ui.details import shown_fields

    people, attempts = campaign(history, sprayed=10)
    c, f = stored(history, attempts + [break_in(people, 4, 800, "192.0.2.3")] + typo_then(people[10], (420, PASSWORD_ONLY)))
    assert f.fields[correlation.SECURE_FIELD] == "user11@contoso.com, user5@contoso.com"
    assert correlation.SECURE_FIELD not in dict(shown_fields(spray_alert(c).fields))


def test_the_persons_own_sign_in_with_mfa_is_no_account_to_secure(history):
    people, attempts = campaign(history, sprayed=10)
    f = spray(history, attempts + typo_then(people[10], (420, WITH_MFA)))[0]
    assert correlation.SECURE_FIELD not in f.fields


def test_a_password_reset_of_the_account_that_got_in_answers_the_break_in(history):
    people, attempts = campaign(history, sprayed=10)
    c, f = stored(history, attempts + [break_in(people, 4, 800, "192.0.2.3")])
    assert spray_alert(c).score == 80
    c.ingest("directory_audit", [response("password_reset", "user5@contoso.com", 900)])
    alert = spray_alert(c)
    assert (alert.score, alert.severity) == (65, Severity.MEDIUM)              # was 80, High: nothing counted
    assert alert.fields["Response"] == f"Password reset {at(900)} by helpdesk@contoso.com (user5@contoso.com)"
    assert responses(alert) == [(-15, f"Response: password reset for user5@contoso.com ({at(900)} by "
                                      f"helpdesk@contoso.com) - the old password no longer works")]
    signal = [a for a in c.recent(50) if a.signal == "password_reset"][0]
    assert signal.fields["Related alerts"] == alert.title


def test_a_sign_in_to_check_is_answered_by_a_reset_of_that_account(history):
    people, attempts = campaign(history, sprayed=10)
    c, _f = stored(history, attempts + typo_then(people[10], (420, PASSWORD_ONLY)))
    assert spray_alert(c).score == 45 + 1 + 5 + 15
    c.ingest("directory_audit", [response("password_reset", "user11@contoso.com", 900)])
    assert spray_alert(c).score == 45 + 1 + 5 + 15 - 15


def test_what_was_done_about_a_sprayed_account_that_did_not_get_in_takes_nothing_off(history):
    people, attempts = campaign(history, sprayed=10)
    c, _f = stored(history, attempts + [break_in(people, 4, 800, "192.0.2.3")])
    c.ingest("directory_audit", [response(kind, "user1@contoso.com", 900)
                                 for kind in ("password_reset", "sessions_revoked", "account_disabled")])
    alert = spray_alert(c)
    assert alert.score == 80 and "Response" not in alert.fields and not responses(alert)


def test_two_accounts_got_in_the_response_counts_once_when_both_have_it(history):
    people, attempts = campaign(history, sprayed=10)
    c, f = stored(history, attempts + [break_in(people, 4, 800, "192.0.2.3"), break_in(people, 6, 805, "192.0.2.2")])
    assert f.fields["Got in"] == "user5@contoso.com, user7@contoso.com" and spray_alert(c).score == 80
    c.ingest("directory_audit", [response("password_reset", "user5@contoso.com", 900)])
    alert = spray_alert(c)
    assert alert.score == 80                                                    # only one of the two: nothing yet
    assert responses(alert) == [(0, f"Response: password reset for user5@contoso.com ({at(900)} by "
                                    f"helpdesk@contoso.com) - not yet for user7@contoso.com; it counts once every "
                                    f"account to secure has it")]
    assert alert.fields["Response"] == (f"Password reset {at(900)} by helpdesk@contoso.com (user5@contoso.com)\n"
                                        f"Password reset not yet: user7@contoso.com")
    c.ingest("directory_audit", [response("password_reset", "user7@contoso.com", 960)])
    alert = spray_alert(c)
    assert (alert.score, alert.severity) == (65, Severity.MEDIUM)              # both: the points once
    assert responses(alert) == [(-15, f"Response: password reset for user5@contoso.com ({at(900)} by "
                                      f"helpdesk@contoso.com), user7@contoso.com ({at(960)} by helpdesk@contoso.com) - "
                                      f"the old password no longer works")]
    assert alert.fields["Response"].split("\n") == [f"Password reset {at(900)} by helpdesk@contoso.com (user5@contoso.com)",
                                                    f"Password reset {at(960)} by helpdesk@contoso.com (user7@contoso.com)"]
    for signal in [a for a in c.recent(50) if a.signal == "password_reset"]:
        assert signal.fields["Related alerts"] == alert.title


def test_a_reset_before_the_alert_began_is_no_answer_to_it(history):
    people, attempts = campaign(history, sprayed=10)
    c, _f = stored(history, attempts + [break_in(people, 4, 800, "192.0.2.3")])
    c.ingest("directory_audit", [response("password_reset", "user5@contoso.com", -30)])
    alert = spray_alert(c)
    assert alert.score == 80 and "Response" not in alert.fields


def test_a_campaign_nobody_got_into_is_answered_by_nothing(history):
    people, attempts = campaign(history, sprayed=10)
    c, _f = stored(history, attempts)
    c.ingest("directory_audit", [response(kind, who["upn"], 900 + n) for n, who in enumerate(people[:10])
                                 for kind in ("password_reset", "account_disabled")])
    alert = spray_alert(c)
    assert alert.score == 50 and "Response" not in alert.fields and not responses(alert)


def test_revoking_the_sessions_alone_does_not_answer_a_guessed_password(history):
    # whoever guessed it signs in again: the password is what has to change (or the account be disabled)
    people, attempts = campaign(history, sprayed=10)
    c, _f = stored(history, attempts + [break_in(people, 4, 800, "192.0.2.3")])
    c.ingest("directory_audit", [response("sessions_revoked", "user5@contoso.com", 900)])
    assert spray_alert(c).score == 80 and "Response" not in spray_alert(c).fields
    c.ingest("directory_audit", [response("account_disabled", "user5@contoso.com", 910)])
    alert = spray_alert(c)
    assert alert.score == 60 and alert.fields["Response"].startswith("Account disabled ")
    # enabled again: the disabling no longer counts - another account enabled again changes nothing
    c.ingest("directory_audit", [response("account_enabled", "user1@contoso.com", 920)])
    assert spray_alert(c).score == 60
    c.ingest("directory_audit", [response("account_enabled", "user5@contoso.com", 930)])
    assert spray_alert(c).score == 80 and "Response" not in spray_alert(c).fields


def test_the_other_accounts_later_sign_ins_do_not_make_a_response_fail(history):
    # user11 put their own typo right at the hotel with MFA long after user5's password was reset: no "did not end it"
    people, attempts = campaign(history, sprayed=10)
    c, f = stored(history, attempts + [break_in(people, 4, 800, "192.0.2.3")] + typo_then(people[10], (1000, WITH_MFA)))
    assert f.fields[correlation.SECURE_FIELD] == "user5@contoso.com"
    c.ingest("directory_audit", [response("password_reset", "user5@contoso.com", 900)])
    alert = spray_alert(c)
    assert alert.score == 80 + 1 - 15 and "did NOT" not in alert.fields["Response"]
    assert correlation.CONTINUED_MARK not in " ".join(t for _p, t in alert.factors)


def test_the_account_that_got_in_signing_in_again_after_its_reset_did_not_end_it(history):
    people, attempts = campaign(history, sprayed=10)
    first = break_in(people, 4, 800, "192.0.2.3")
    c, _f = stored(history, attempts + [first])
    c.ingest("directory_audit", [response("password_reset", "user5@contoso.com", 900)])
    assert spray_alert(c).score == 65
    again = break_in(people, 4, 1000, "192.0.2.3")                             # after the reset: still in
    c.ingest("signin_threats", [spray(history, [again, attempts[-1]])[0]])     # (the rule runs on a wrong password)
    alert = spray_alert(c)
    assert alert.score == 80 + correlation.CONTINUED_POINTS
    assert alert.fields["Response"] == (f"Password reset {at(900)} by helpdesk@contoso.com (user5@contoso.com) - did NOT "
                                        f"end it (1 successful sign-in(s) since)")
    texts = [t for _p, t in responses(alert)]
    assert any(t.startswith(f"Response: password reset for user5@contoso.com ({at(900)} by helpdesk@contoso.com) - but "
                            f"it did not end this: 1 successful sign-in(s) of that account came after it") for t in texts)
    assert any(correlation.CONTINUED_MARK in t for t in texts)
