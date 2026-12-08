"""The tie engine (radar.ties): when a later alert "follows on from" an earlier one. Six rules - the same session,
the same known attacker address, the same address new to the account, the device or the credential registered then,
and in time with nothing shared - each with where it stops; and what never ties: the same rule, own keys, the same
account and time alone, the same country, an earlier step below Low, responses, what lies too far apart."""
from datetime import datetime, timedelta, timezone
from itertools import count

import pytest

from radar import ties
from radar.alerts import Alert
from radar.plugin_api import ProofKey, Severity

T = datetime(2026, 11, 9, 8, 0, tzinfo=timezone.utc)
ANNA, BEN, ADMIN = "anna@contoso.com", "ben@contoso.com", "admin@contoso.com"
APP = "app:payroll sync"
SESSION = "5f0c2a8e-1111-4a2b-9c3d-000000000001"
DEVICE = "7d1e9b40-2222-4c5d-8e6f-000000000002"
CREDENTIAL = "c3a7f210-3333-4e8f-9a0b-000000000003"
ATTACKER = "203.0.113.66"
HOTEL, ELSEWHERE, OFFICE = "198.51.100.23", "192.0.2.44", "192.0.2.10"
SCORE = {Severity.INFO: 10, Severity.LOW: 35, Severity.MEDIUM: 55, Severity.HIGH: 80}
_ids = count(1)


def alert(key, rule, level="low", hours=0.0, user=ANNA, **kw):
    sev = Severity.parse(level)
    when = T + timedelta(hours=hours)
    return Alert(id=next(_ids), key=key, plugin_id=kw.pop("plugin", "signin_threats"), rule_id=rule, severity=sev,
                 title=kw.pop("title", f"{rule}: {user}"), summary="", recommendation="",
                 fields=kw.pop("fields", {"User": user}), evidence=kw.pop("evidence", []), links=[], occurred_at=when, first_seen=when,
                 last_seen=when, status=kw.pop("status", "active"), score=kw.pop("score", SCORE[sev]),
                 factors=kw.pop("factors", []), subjects=kw.pop("subjects", [user]), signal=kw.pop("signal", ""),
                 base_severity=sev, **kw)


def key(kind, value, own=False, source="sign-in", hours=None):
    return ProofKey(kind, value, None if hours is None else T + timedelta(hours=hours), own, source)


def tie(later, earlier, keys_later=(), keys_earlier=()):
    return ties.find(later, earlier, list(keys_later), list(keys_earlier))


def session(own=False, source="sign-in"):
    return key("session", SESSION, own, source)


# =============================================================== 1. the same session
def test_a_later_step_in_the_same_session_that_goes_further_follows_on():
    a, b = alert("a", "aitm_replay", "high", 0), alert("b", "mfa_change", "low", 0.3)
    assert tie(b, a, [session(source="matched")], [session()]) == ties.Tie("session", SESSION, "same session")


@pytest.mark.parametrize("hours, tied", [(24, True), (24 + 1 / 60, False)])
def test_a_shared_session_ties_within_24_hours_and_not_a_minute_later(hours, tied):
    a, b = alert("a", "new_country", "low", 0), alert("b", "mfa_change", "low", hours)
    assert (tie(b, a, [session()], [session()]) is not None) is tied


def test_a_session_ties_when_one_of_its_two_keys_is_not_own_and_never_when_both_are():
    a, b = alert("a", "new_country", "low", 0), alert("b", "mfa_change", "low", 2)
    assert tie(b, a, [session(own=True)], [session()]).kind == "session"
    assert tie(b, a, [session()], [session(own=True)]).kind == "session"
    assert tie(b, a, [session(own=True)], [session(own=True)]) is None


def test_a_shared_session_without_going_further_is_no_tie():
    assert tie(alert("b", "risky_signin", "low", 2), alert("a", "new_country", "low", 0), [session()], [session()]) is None
    assert tie(alert("b", "new_country", "low", 2), alert("a", "mfa_change", "low", 0), [session()], [session()]) is None
    # a rule without a stage: going further cannot be said
    assert tie(alert("b", "some_rule", "high", 2), alert("a", "new_country", "low", 0), [session()], [session()]) is None


def test_a_session_across_accounts_ties_only_when_the_suspected_account_did_it():
    suspected = alert("a", "new_country", "medium", 0, user=ADMIN)
    role = alert("b", "role_assignment", "medium", 1, user=BEN, subjects=[ADMIN, BEN])
    assert tie(role, suspected, [session(), key("actor", ADMIN, source="audit")], [session()]) == \
        ties.Tie("session", SESSION, f"in {ADMIN}'s session")
    low = alert("a", "new_country", "low", 0, user=ADMIN)
    assert tie(role, low, [session(), key("actor", ADMIN, source="audit")], [session()]) is None      # not suspected
    assert tie(alert("b", "mfa_change", "low", 1, user=BEN), suspected, [session()], [session()]) is None  # no actor


# =============================================================== 2. a known attacker address
def attacker(own=False, hours=None):
    return key("attacker", ATTACKER, own, hours=hours)


def test_two_accounts_from_one_known_attacker_address_follow_on_whatever_the_stages():
    a, b = alert("a", "brute_force", "low", 0, user=ANNA), alert("b", "hostile_reuse", "low", 50, user=BEN)
    assert tie(b, a, [attacker()], [attacker()]) == ties.Tie("attacker", ATTACKER, "the same known attacker address")


@pytest.mark.parametrize("hours, tied", [(24 * 7, True), (24 * 7 + 1, False)])
def test_an_attacker_address_ties_within_7_days(hours, tied):
    a, b = alert("a", "brute_force", "low", 0, user=ANNA), alert("b", "new_country", "low", hours, user=BEN)
    assert (tie(b, a, [attacker()], [attacker()]) is not None) is tied


def test_an_attacker_address_on_one_account_ties_only_when_the_later_step_goes_further():
    a = alert("a", "hostile_reuse", "low", 0)
    assert tie(alert("b", "brute_force", "low", 5), a, [attacker()], [attacker()]) is None
    assert tie(alert("b", "new_country", "low", 5), a, [attacker()], [attacker()]).kind == "attacker"


def test_an_attacker_address_marked_own_never_ties():
    a, b = alert("a", "brute_force", "low", 0, user=ANNA), alert("b", "new_country", "low", 5, user=BEN)
    assert tie(b, a, [attacker(own=True)], [attacker()]) is None


# =============================================================== 3. the same address, new to the account
def address(value=HOTEL, own=False, source="sign-in", hours=None):
    return key("address", value, own, source, hours)


def test_the_same_address_new_to_the_account_ties_a_step_that_goes_further():
    a, b = alert("a", "device_code", "high", 0), alert("b", "device_registration", "low", 1, signal="device_registered")
    assert tie(b, a, [address(source="audit")], [address()]) == \
        ties.Tie("address", HOTEL, "same address, new to the account")


@pytest.mark.parametrize("hours, tied", [(72, True), (72 + 1 / 60, False)])
def test_a_shared_address_ties_within_72_hours(hours, tied):
    a, b = alert("a", "new_country", "low", 0), alert("b", "mfa_change", "low", hours)
    assert (tie(b, a, [address()], [address()]) is not None) is tied


def test_an_address_ties_only_when_it_was_new_at_the_earlier_step_and_the_later_step_goes_further():
    a, b = alert("a", "new_country", "low", 0), alert("b", "mfa_change", "low", 2)
    assert tie(b, a, [address()], [address(own=True)]) is None
    assert tie(alert("b", "risky_signin", "low", 2), a, [address()], [address()]) is None


def test_an_address_held_for_a_day_does_not_become_the_persons_own():
    """Somebody who got in keeps one address for 13 hours and then adds a method from it: the address counts as the
    account's own by then - it was new at the first step, and that is what ties."""
    a, b = alert("a", "unfamiliar_signin", "medium", 0), alert("b", "mfa_change", "low", 13)
    assert tie(b, a, [address(own=True, source="audit")], [address()]) == \
        ties.Tie("address", HOTEL, "same address, new to the account")


def test_the_persons_own_device_at_a_place_that_became_theirs_ties_nothing():
    """A trip: the hotel's address was new on arrival; two days later the person adds a method there from their own
    laptop."""
    a, b = alert("a", "new_country", "medium", 0), alert("b", "mfa_change", "medium", 20)
    here = [address(own=True), key("device", DEVICE, own=True)]
    assert tie(b, a, here, [address()]) is None


def test_in_time_is_not_cut_by_an_address_that_was_new_at_the_earlier_step():
    a, b = alert("a", "password_not_completed", "medium", 0), alert("b", "mfa_change", "medium", 13)
    assert tie(b, a, [address(ELSEWHERE, own=True)], [address(HOTEL)]) is None      # wholly from an own place
    got = tie(b, a, [address(HOTEL, own=True), key("session", SESSION, own=True)], [address(HOTEL)])
    assert got is not None and got.kind == "address"


def test_an_address_across_accounts_ties_when_the_suspected_account_acted_on_the_other():
    suspected = alert("a", "new_country", "medium", 0, user=ADMIN)
    role = alert("b", "role_assignment", "medium", 4, user=BEN, subjects=[ADMIN, BEN])
    acted = [address(source="audit"), key("actor", ADMIN, source="audit")]
    assert tie(role, suspected, acted, [address()]) == \
        ties.Tie("address", HOTEL, f"from the address of {ADMIN}'s session")
    # an administrator under no real suspicion (Low) is at work: nothing ties the two accounts
    assert tie(role, alert("a", "new_country", "low", 0, user=ADMIN), acted, [address()]) is None
    # two accounts at one address, and neither acted on the other: nothing either
    assert tie(alert("b", "mfa_change", "medium", 4, user=BEN), suspected, [address()], [address()]) is None


# =============================================================== 4. the device registered then
def registered_device(own=False):
    return key("device", DEVICE, own, "registered")


def test_a_sign_in_with_the_device_registered_before_follows_on_whatever_the_stages():
    reg = alert("a", "device_registration", "low", 0, signal="device_registered")
    signin = alert("b", "unfamiliar_signin", "low", 10)                      # stage 3 after stage 4: no condition
    assert tie(signin, reg, [key("device", DEVICE), address()], [registered_device()]) == \
        ties.Tie("device", DEVICE, "the device registered then")


@pytest.mark.parametrize("hours, tied", [(72, True), (73, False)])
def test_a_registered_device_ties_within_72_hours(hours, tied):
    reg, signin = alert("a", "device_registration", "low", 0), alert("b", "unfamiliar_signin", "low", hours)
    assert (tie(signin, reg, [key("device", DEVICE)], [registered_device()]) is not None) is tied


def test_a_device_ties_only_when_registered_new_used_in_a_sign_in_by_the_same_account_not_from_its_own_place():
    reg, signin = alert("a", "device_registration", "low", 0), alert("b", "unfamiliar_signin", "low", 10)
    assert tie(signin, reg, [key("device", DEVICE)], [registered_device(own=True)]) is None        # the person's own
    assert tie(signin, reg, [key("device", DEVICE, source="registered")], [registered_device()]) is None
    assert tie(signin, reg, [key("device", DEVICE)], [key("device", DEVICE)]) is None              # not registered
    assert tie(alert("b", "unfamiliar_signin", "low", 10, user=BEN), reg, [key("device", DEVICE)],
               [registered_device()]) is None                                                    # another account
    assert tie(signin, reg, [key("device", DEVICE), address(OFFICE, own=True)], [registered_device()]) is None


# =============================================================== 5. the credential added then
def app_alert(key_, rule, level, hours, **kw):
    return alert(key_, rule, level, hours, user=APP, subjects=[APP], fields={"App": "Payroll Sync"}, **kw)


NEW_COUNTRY = [(40, "Signed in from a country it never used (BR)")]


def test_an_application_signing_in_with_the_credential_added_then_follows_on():
    added = app_alert("a", "app_credentials", "medium", 0)
    used = app_alert("b", "app_signins", "medium", 50, factors=NEW_COUNTRY)
    assert tie(used, added, [key("credential", CREDENTIAL), address()], [key("credential", CREDENTIAL, source="registered")]) == \
        ties.Tie("credential", CREDENTIAL, "the credential added then")


@pytest.mark.parametrize("hours, tied", [(24 * 7, True), (24 * 7 + 1, False)])
def test_a_credential_ties_within_7_days(hours, tied):
    added, used = app_alert("a", "app_credentials", "medium", 0), app_alert("b", "app_signins", "low", hours)
    assert (tie(used, added, [key("credential", CREDENTIAL)], [key("credential", CREDENTIAL, source="registered")])
            is not None) is tied


def test_a_credential_used_from_the_applications_usual_networks_or_added_as_its_own_does_not_tie():
    added, used = app_alert("a", "app_credentials", "medium", 0), app_alert("b", "app_signins", "low", 20)
    usual = [key("credential", CREDENTIAL), address(OFFICE, own=True)]
    assert tie(used, added, usual, [key("credential", CREDENTIAL, source="registered")]) is None
    assert tie(used, added, [key("credential", CREDENTIAL)], [key("credential", CREDENTIAL, own=True, source="registered")]) is None


# =============================================================== 6. in time, nothing shared
def test_password_known_then_a_sign_in_from_elsewhere_within_a_day_follows_on_in_time():
    a, b = alert("a", "password_not_completed", "low", 0), alert("b", "new_country", "low", 5)
    assert tie(b, a, [address(ELSEWHERE)], [address(HOTEL)]) == ties.Tie(ties.IN_TIME, "", "nothing shared; it followed within 5 h")


def test_two_medium_steps_the_later_one_a_way_to_stay_follow_on_in_time():
    a, b = alert("a", "new_country", "medium", 0), alert("b", "mfa_change", "medium", 7.5)
    assert tie(b, a, [address(ELSEWHERE)], [address(HOTEL)]).text == "nothing shared; it followed within 8 h"


def test_in_time_needs_password_known_or_two_medium_steps_and_a_later_one_that_goes_further():
    assert tie(alert("b", "mfa_change", "medium", 3), alert("a", "new_country", "low", 0)) is None       # Low first
    assert tie(alert("b", "mfa_change", "low", 3), alert("a", "new_country", "medium", 0)) is None       # Low later
    assert tie(alert("b", "risky_signin", "medium", 3), alert("a", "new_country", "medium", 0)) is None  # no further
    assert tie(alert("b", "mfa_change", "low", 3), alert("a", "password_not_completed", "low", 0)).kind == ties.IN_TIME


@pytest.mark.parametrize("hours, tied", [(24, True), (25, False)])
def test_in_time_means_within_24_hours(hours, tied):
    a, b = alert("a", "password_not_completed", "low", 0), alert("b", "new_country", "low", hours)
    assert (tie(b, a) is not None) is tied


def test_in_time_never_ties_a_later_step_from_the_persons_own_place_or_another_account():
    a = alert("a", "password_not_completed", "low", 0)
    assert tie(alert("b", "new_country", "low", 5), a, [address(OFFICE, own=True), key("device", DEVICE, own=True)]) is None
    assert tie(alert("b", "new_country", "low", 5, user=BEN), a) is None
    # (a later step that says nothing about where it came from is not taken for the person's own)
    assert tie(alert("b", "new_country", "low", 5), a, [session(own=True)]).kind == ties.IN_TIME


def test_in_time_never_ties_to_an_earlier_step_from_the_persons_own_place():
    # an MFA prompt reported as not theirs - from the account's own device in its usual surroundings: a mistake
    reported = alert("a", "mfa_report", "low", 0)
    own = [address(OFFICE, own=True), key("device", DEVICE, own=True)]
    assert tie(alert("b", "new_country", "low", 5), reported, [address(ELSEWHERE)], own) is None
    assert tie(alert("b", "new_country", "low", 5), reported, [address(ELSEWHERE)], [address(HOTEL)]).kind == ties.IN_TIME


def test_a_shared_key_comes_before_in_time():
    a, b = alert("a", "password_not_completed", "medium", 0), alert("b", "new_country", "medium", 2)
    assert tie(b, a, [session()], [session()]).kind == "session"


# =============================================================== what never ties
def test_two_alerts_of_the_same_rule_never_tie():
    a, b = alert("a", "new_country", "medium", 0), alert("b", "new_country", "high", 2)
    assert tie(b, a, [session(), address()], [session(), address()]) is None


def test_the_same_account_and_time_alone_or_the_same_country_alone_are_no_tie():
    a = alert("a", "new_country", "low", 0, fields={"User": ANNA, "Country": "FR"})
    b = alert("b", "risky_signin", "low", 1, fields={"User": ANNA, "Country": "FR"})
    assert tie(b, a, [address(ELSEWHERE)], [address(HOTEL)]) is None


def test_own_keys_never_tie():
    a, b = alert("a", "new_country", "medium", 0), alert("b", "mfa_change", "low", 2)
    own = [address(OFFICE, own=True), session(own=True), key("attacker", ATTACKER, own=True), key("device", DEVICE, own=True)]
    assert tie(b, a, own, own) is None


def test_an_earlier_step_below_low_never_ties_whatever_happened_to_it_does_not_matter():
    b = alert("b", "mfa_change", "low", 1)
    assert tie(b, alert("a", "new_country", "info", 0, status="muted"), [session()], [session()]) is None
    for status in ("dismissed", "muted", "snoozed"):            # dismissed, logged only by a rule switched off ...
        assert tie(b, alert("a", "new_country", "low", 0, status=status), [session()], [session()]).kind == "session"


def test_responses_system_notices_chain_alerts_and_merged_alerts_are_no_steps():
    b = alert("b", "mfa_change", "low", 1)
    others = [alert("a", "session_revocations", "low", 0, signal="sessions_revoked"),
              alert("a", "health", "medium", 0, plugin="core"),
              alert("a", "attack_chain", "high", 0, plugin="correlation"),
              alert("a", "new_country", "low", 0, fields={"User": ANNA, "Merged into": "x"})]
    for a in others:
        assert tie(b, a, [session()], [session()]) is None, a
    reset = alert("b", "password_reset_rule", "low", 1, signal="password_reset")
    assert tie(reset, alert("a", "new_country", "low", 0), [session()], [session()]) is None


def test_the_later_step_must_be_later_a_little_earlier_only_when_the_stage_order_is_clear():
    a = alert("a", "new_country", "low", 0)
    assert tie(alert("b", "mfa_change", "low", -1.5), a, [session()], [session()]).kind == "session"   # log latency
    assert tie(alert("b", "mfa_change", "low", -2.5), a, [session()], [session()]) is None
    reg = alert("a", "device_registration", "low", 0)
    assert tie(alert("b", "unfamiliar_signin", "low", -1), reg, [key("device", DEVICE)], [registered_device()]) is None


def test_keys_carry_their_own_time():
    """A campaign that began days ago and still used the address yesterday: what counts is when the two events that
    carried the address happened."""
    a, b = alert("a", "new_country", "low", 0), alert("b", "mfa_change", "low", 24 * 5)
    assert tie(b, a, [address(hours=24 * 5)], [address(hours=24 * 4)]).kind == "address"
    assert tie(b, a, [address(hours=24 * 5)], [address(hours=0)]) is None


# =============================================================== the rating
def test_a_tie_adds_ten_and_in_time_five():
    assert ties.bonus(ties.Tie("session", SESSION, "same session")) == 10
    assert ties.bonus(ties.Tie(ties.IN_TIME, "", "nothing shared; it followed within 2 h")) == 5


SAME = ties.Tie("session", SESSION, "same session")


def test_the_rating_is_raised_to_the_earlier_steps_own_score_plus_ten_and_shown_as_one_line():
    a = alert("a", "aitm_replay", "high", score=80, title="AiTM sign-in: anna")
    score, factors = ties.rate(35, [(35, "rated 35")], [(SAME, a)])
    assert score == 90 and factors == [(35, "rated 35"), (55, "Follows on from AiTM sign-in: anna (same session)")]
    assert ties.rate(score, factors, [(SAME, a)]) == (score, factors)       # applied again: it never stacks
    assert ties.rate(70, [(70, "rated 70")], [(SAME, alert("a", "x", score=40))])[0] == 80
    in_time = ties.Tie(ties.IN_TIME, "", "nothing shared; it followed within 3 h")
    assert ties.rate(35, [(35, "rated 35")], [(in_time, alert("a", "x", score=50))])[0] == 55
    assert ties.rate(95, [(95, "rated 95")], [(SAME, a)])[0] == 100         # capped


def test_of_several_earlier_steps_the_strongest_gives_the_one_line():
    weak, strong = alert("w", "x", score=40, title="weak"), alert("s", "y", score=75, title="strong")
    score, factors = ties.rate(30, [(30, "rated")], [(SAME, weak), (SAME, strong)])
    assert score == 85 and [t for _p, t in factors] == ["rated", "Follows on from strong (same session)"]


def test_the_rating_keeps_the_responses_after_the_tie_and_counts_from_the_own_score():
    response = (-15, "Response: sessions revoked 10.11.2026 09:00 UTC+1 by helpdesk@contoso.com - sign-ins and tokens "
                     "from before that no longer work")
    score, factors = ties.rate(45, [(60, "rated 60"), response], [(SAME, alert("a", "x", score=70, title="A"))])
    assert score == 65 and factors == [(60, "rated 60"), (20, "Follows on from A (same session)"), response]
    assert ties.rate(score, factors, [(SAME, alert("a", "x", score=70, title="A"))]) == (score, factors)


def test_what_a_correlation_added_comes_after_the_tie_and_the_tie_gives_way_before_100():
    partner = (25, "The admin or app behind this consent has other suspicious activity: Session theft")
    a = alert("a", "session_theft", "high", score=75, title="Session theft")
    score, factors = ties.rate(55, [(30, "rated 30"), partner], [(SAME, a)])
    # raised to 75 + 10 = 85, the partner's 25 on top would make 110: the tie line gives way to 100
    assert score == 100 and factors == [(30, "rated 30"), (45, "Follows on from Session theft (same session)"), partner]
    assert sum(p for p, _t in factors) == score and ties.own_score(score, factors) == 30
    assert ties.rate(score, factors, [(SAME, a)]) == (score, factors)
    # (the tie line first, the partner after it: the same)
    assert ties.rate(110, [(30, "rated 30"), (55, "Follows on from Session theft (same session)"), partner],
                     [(SAME, a)]) == (score, factors)


def test_the_earlier_steps_own_score_is_without_its_responses_and_its_own_ties():
    a = alert("a", "x", score=85, title="A", factors=[(70, "rated 70"), (30, "Follows on from Z (same session)"),
                                                      (-15, "Response: password reset")])
    assert ties.own_score(a.score, a.factors) == 70
    assert ties.rate(20, [(20, "rated")], [(SAME, a)])[0] == 80


def test_without_ties_the_rating_is_left_as_it_is_and_a_tie_line_that_lost_its_earlier_step_goes():
    assert ties.rate(45, [(60, "rated"), (-15, "Response: x")], []) == (45, [(60, "rated"), (-15, "Response: x")])
    assert ties.rate(90, [(35, "rated"), (55, "Follows on from A (same session)")], []) == (35, [(35, "rated")])


# =============================================================== the same account
def test_the_same_account_is_a_shared_account_or_application_not_the_one_who_only_did_it():
    a = alert("a", "new_country", "low", user=ANNA)
    assert ties.same_account(a, alert("b", "x", user=ANNA))
    assert not ties.same_account(a, alert("b", "x", user=BEN))
    assert ties.same_account(app_alert("a", "app_credentials", "low", 0), app_alert("b", "app_signins", "low", 1))
    did = alert("b", "role_assignment", subjects=[ANNA, BEN])
    assert ties.same_account(a, did) and not ties.same_account(a, did, actors_b=[ANNA])


# ------------------------------------------------------------------ one event seen twice, and harmless later steps
def test_two_rules_judging_the_same_sign_in_are_one_event_not_two_steps():
    row = [{"Sign-in ID": "s-1"}]
    a = alert("a", "password_not_completed", "medium", 0, evidence=row)
    b = alert("b", "new_country", "medium", 0.01, evidence=row)
    assert tie(b, a, [session()], [session()]) is None
    # what was done in that sign-in is a later stage and stays a step
    c = alert("c", "mfa_change", "medium", 0.02, evidence=row)
    assert tie(c, b, [session()], [session()]) == ties.Tie("session", SESSION, "same session")


def test_a_step_judged_harmless_follows_on_only_from_a_suspicion_of_at_least_medium():
    b = alert("b", "mfa_change", "info", 2)
    assert tie(b, alert("a", "new_country", "low", 0), [address()], [address()]) is None
    assert tie(b, alert("a", "new_country", "medium", 0), [address()], [address()]) is not None
