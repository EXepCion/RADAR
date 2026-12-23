"""A slow password spray: what proves the person at an address, and what a sign-in with MFA proves.

Colleagues at one hotel or conference each mistype once there (later than put_right allows): every typo counts towards
the campaign, and each one's later sign-in comes "from an address another account's wrong password came from". That
other account's wrong password shows the attacker's address only where nothing proves that account a person there
itself - a sign-in of its own from there whose MFA proves the person. And a sign-in that proves the person, from where
its own wrong password came from as well, is the person putting the typo right.

MFA proves the person only when it cannot be the guesser's own: an account without any MFA method, or with one set up
once the guessing had begun, can be completed by whoever has the password - he registers a method of his own."""
from datetime import timedelta

from conftest import T0, make_signin
from radar.plugin_api import Severity
from radar.plugins.signin_threats import rules
from radar.plugins.signin_threats.accounts import AccountDirectory, AccountInfo
from radar.plugins.signin_threats.models import AccountChange
from radar.plugins.signin_threats.rules import RuleContext
from test_signin_review import HOME, guess, staff
from test_slow_spray_got_in import HOTEL, OWN_PLACE, PASSWORD_ONLY, WITH_MFA, factors_naming

DAY = 60 * 24


def spray(history, new, accounts=None):
    history.add(new)
    return rules.slow_spray(RuleContext.build(new, history, {}, T0 + timedelta(minutes=DAY - 60), accounts=accounts))


def at_hotel(who, typo, *later):
    """The account's wrong password at the hotel (minute ``typo``), and what it did from there later (minute, details)."""
    return [make_signin(typo, **who, **HOTEL, error_code=50126)] + [
        make_signin(minute, **who, **HOTEL, **kw) for minute, kw in later]


def colleagues(history, sprayed=8):
    """``sprayed`` accounts guessed at from residential proxies, and two (or more) colleagues on top: the hotel's."""
    people = staff(history, sprayed + 3)
    return people, [guess(90 * n, who, n) for n, who in enumerate(people[:sprayed])]


# ============================================================ gap 1: colleagues at one address
def test_two_colleagues_who_mistyped_at_one_hotel_and_signed_in_with_mfa_are_no_break_in(history):
    people, attempts = colleagues(history)
    hotel = at_hotel(people[8], 300, (420, WITH_MFA)) + at_hotel(people[9], 310, (430, WITH_MFA))
    f = spray(history, attempts + hotel)[0]
    assert (f.score, f.severity) == (45 + 5, Severity.MEDIUM)                  # was 80, High: both "taken over"
    assert "Got in" not in f.fields and "got past the password" not in f.title + f.summary
    assert f.fields[OWN_PLACE] == "user10@contoso.com (with MFA), user9@contoso.com (with MFA)"
    assert "taken over" not in f.recommendation


def test_a_colleague_with_mfa_and_one_with_the_password_alone_is_a_sign_in_to_check(history):
    people, attempts = colleagues(history)
    hotel = at_hotel(people[8], 300, (420, WITH_MFA)) + at_hotel(people[9], 310, (430, PASSWORD_ONLY))
    f = spray(history, attempts + hotel)[0]
    assert (f.score, f.severity) == (45 + 5 + 15, Severity.MEDIUM)             # was 80, High: both "taken over"
    assert "Got in" not in f.fields and f.title.endswith(" - a sign-in to check")
    assert f.fields[OWN_PLACE] == "user10@contoso.com (without MFA), user9@contoso.com (with MFA)"


def test_two_accounts_guessed_from_one_address_that_both_got_in_with_the_password_alone_are_a_break_in(history):
    # nothing proves either a person there: each one's wrong password is as much the attacker's as a typo
    people, attempts = colleagues(history)
    hotel = at_hotel(people[8], 300, (420, PASSWORD_ONLY)) + at_hotel(people[9], 310, (430, PASSWORD_ONLY))
    f = spray(history, attempts + hotel)[0]
    assert (f.score, f.severity) == (45 + 5 + 30, Severity.HIGH)               # as before
    assert f.fields["Got in"] == "user10@contoso.com, user9@contoso.com" and OWN_PLACE not in f.fields


def test_an_address_another_account_was_only_tried_from_is_the_attackers_as_before(history):
    people, attempts = colleagues(history)
    hotel = at_hotel(people[8], 300) + at_hotel(people[9], 310, (430, PASSWORD_ONLY))   # user9 never signed in there
    f = spray(history, attempts + hotel)[0]
    assert (f.score, f.severity) == (45 + 5 + 30, Severity.HIGH)               # as before
    assert f.fields["Got in"] == "user10@contoso.com" and OWN_PLACE not in f.fields


def test_a_person_at_the_address_does_not_clear_another_account_only_tried_from_there(history):
    # user9 is a person at the hotel; user8 was only tried from there and never signed in: that stays the attacker's
    people, attempts = colleagues(history, sprayed=7)
    hotel = (at_hotel(people[7], 290) + at_hotel(people[8], 300, (420, WITH_MFA))
             + at_hotel(people[9], 310, (430, PASSWORD_ONLY)))
    f = spray(history, attempts + hotel)[0]
    assert (f.score, f.severity) == (45 + 5 + 30, Severity.HIGH)
    assert f.fields["Got in"] == "user10@contoso.com"                         # was user10 and user9
    assert f.fields[OWN_PLACE] == "user9@contoso.com (with MFA)"


def test_mfa_that_does_not_prove_the_person_makes_nobody_a_person_there(history):
    # user9's MFA method was registered at the hotel, after the campaign began: it may be the guesser's own
    people, attempts = colleagues(history)
    history.add_changes([registered(people[8], 400)])
    hotel = at_hotel(people[8], 300, (420, WITH_MFA)) + at_hotel(people[9], 310, (430, PASSWORD_ONLY))
    f = spray(history, attempts + hotel)[0]
    assert (f.score, f.severity) == (45 + 5 + 30, Severity.HIGH)               # as before
    assert f.fields["Got in"] == "user10@contoso.com, user9@contoso.com"


# ============================================================ gap 2: what MFA proves
def registered(who, minute, kind="method_added"):
    return AccountChange(id=f"chg-{who['user_id']}-{minute}", created=T0 + timedelta(minutes=minute),
                         user_id=who["user_id"], upn=who["upn"], kind=kind,
                         detail="User registered security info (Microsoft Authenticator)", actor=who["upn"])


def own_place(history, *later, sprayed=9):
    """``sprayed`` accounts guessed at, and one more that mistyped at the hotel and signed in from there later."""
    people = staff(history, sprayed + 1)
    attempts = [guess(90 * n, who, n) for n, who in enumerate(people[:sprayed])]
    return people[sprayed], attempts + at_hotel(people[sprayed], 300, *later)


def test_mfa_with_a_method_registered_after_the_campaign_began_is_a_sign_in_to_check(history):
    who, signins = own_place(history, (420, WITH_MFA))
    history.add_changes([registered(who, 400)])                                # 20 minutes before the sign-in
    f = spray(history, signins)[0]
    assert (f.score, f.severity) == (45 + 5 + 15, Severity.MEDIUM)             # was 50: "with MFA, most likely the person"
    assert f.fields[OWN_PLACE] == "user10@contoso.com (with a new MFA method)" and "Got in" not in f.fields
    assert f.title.endswith(" - a sign-in to check") and "Ask user10@contoso.com" in f.recommendation
    assert "delete any MFA method they did not set up themselves" in f.recommendation   # (it could reset the password)
    [(points, reason)] = factors_naming(f, "user10@contoso.com")
    assert points == 15 and "with an MFA method registered only on " in reason
    assert "typo" in reason and "guess that worked" in reason                 # both readings
    assert "most likely the person" not in reason


def test_one_without_mfa_and_one_with_a_new_method_are_one_sign_in_to_check_each_named_once(history):
    people = staff(history, 11)
    attempts = [guess(90 * n, who, n) for n, who in enumerate(people[:9])]
    other_hotel = dict(HOTEL, ip="203.0.113.41", asn=64641)
    mine = at_hotel(people[9], 300, (420, WITH_MFA)) + [
        make_signin(320, **people[10], **other_hotel, error_code=50126),
        make_signin(440, **people[10], **other_hotel, **PASSWORD_ONLY)]
    history.add_changes([registered(people[9], 400)])
    f = spray(history, attempts + mine)[0]
    assert (f.score, f.severity) == (45 + 1 + 5 + 15, Severity.MEDIUM)        # the 15 once, as for two without MFA
    assert f.fields[OWN_PLACE] == "user10@contoso.com (with a new MFA method), user11@contoso.com (without MFA)"
    [(points, reason)] = factors_naming(f, "user11@contoso.com")
    assert points == 15 and "user10@contoso.com with an MFA method registered only on " in reason
    assert "user11@contoso.com (without MFA)" in reason and len(factors_naming(f, "user10@contoso.com")) == 1


def test_a_temporary_access_pass_issued_during_the_campaign_proves_nothing_either(history):
    who, signins = own_place(history, (420, WITH_MFA))
    history.add_changes([registered(who, 380, kind="tap_issued")])
    f = spray(history, signins)[0]
    assert f.score == 45 + 5 + 15 and f.fields[OWN_PLACE] == "user10@contoso.com (with a new MFA method)"
    [(points, reason)] = factors_naming(f, "user10@contoso.com")
    assert "with a Temporary Access Pass issued only on " in reason


def test_mfa_with_a_method_registered_months_before_is_the_person_as_before(history):
    who, signins = own_place(history, (420, WITH_MFA))
    history.add_changes([registered(who, -90 * DAY)])
    f = spray(history, signins)[0]
    assert (f.score, f.severity) == (45 + 5, Severity.MEDIUM)                  # as before
    assert f.fields[OWN_PLACE] == "user10@contoso.com (with MFA)" and "delete any MFA method" not in f.recommendation
    [(points, reason)] = factors_naming(f, "user10@contoso.com")
    assert points == 0 and "most likely the person" in reason


def test_an_approval_on_the_usual_authenticator_is_the_person_whatever_was_registered_meanwhile(history):
    # the person added a passkey on the trip; the sign-in was approved on the phone the account has used for days
    who, signins = own_place(history, (420, dict(WITH_MFA, mfa_device_id="auth-10")))
    history.add([make_signin(-DAY * d, **who, ip="198.51.100.20", device_id="lap10", mfa_device_id="auth-10", **HOME)
                 for d in range(1, 4)])
    history.add_changes([registered(who, 400)])
    f = spray(history, signins)[0]
    assert (f.score, f.fields[OWN_PLACE]) == (45 + 5, "user10@contoso.com (with MFA)")


def test_an_approval_on_an_authenticator_new_to_the_account_proves_nothing_with_a_registration_on_record(history):
    who, signins = own_place(history, (420, dict(WITH_MFA, mfa_device_id="auth-x")))
    history.add([make_signin(-DAY * d, **who, ip="198.51.100.20", device_id="lap10", mfa_device_id="auth-10", **HOME)
                 for d in range(1, 4)])
    history.add_changes([registered(who, 400)])
    f = spray(history, signins)[0]
    assert (f.score, f.fields[OWN_PLACE]) == (45 + 5 + 15, "user10@contoso.com (with a new MFA method)")


def directory(who, **kw):
    acct = AccountInfo(user_id=who["user_id"], upn=who["upn"], **kw)
    return AccountDirectory({who["user_id"]: acct}, synced_at=T0 - timedelta(hours=6))


def test_mfa_on_an_account_the_copy_of_the_accounts_knows_without_any_method_is_a_sign_in_to_check(history):
    who, signins = own_place(history, (420, WITH_MFA))
    f = spray(history, signins, accounts=directory(who, mfa_registered=False))[0]
    assert (f.score, f.severity) == (45 + 5 + 15, Severity.MEDIUM)             # was 50
    assert f.fields[OWN_PLACE] == "user10@contoso.com (with a new MFA method)"
    [(points, reason)] = factors_naming(f, "user10@contoso.com")
    assert points == 15 and "with MFA on an account that had no MFA method registered on " in reason


def test_mfa_on_an_account_the_copy_knows_with_a_method_is_the_person_as_before(history):
    who, signins = own_place(history, (420, WITH_MFA))
    f = spray(history, signins, accounts=directory(who, mfa_registered=True, mfa_methods=["microsoftAuthenticatorPush"]))[0]
    assert (f.score, f.fields[OWN_PLACE]) == (45 + 5, "user10@contoso.com (with MFA)")


def test_with_nothing_on_record_either_way_mfa_is_the_person_as_before(history):
    """No copy of the accounts and no account change on record (the audit log not read, or nothing registered): MFA
    counts as the person's, as before. Every MFA method a guesser registers is in the audit log RADAR reads with every
    scan (and is judged there by itself); without that, holding every MFA as unproven would rate the person putting
    their own typo right as "a sign-in to check" in every tenant RADAR cannot read accounts or the audit log of."""
    who, signins = own_place(history, (420, WITH_MFA))
    f = spray(history, signins)[0]
    assert (f.score, f.fields[OWN_PLACE]) == (45 + 5, "user10@contoso.com (with MFA)")
