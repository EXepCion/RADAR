"""The stages of an account takeover: which stage a rule's alert stands for (what follows on from what: test_ties*)."""
from radar import chains


def test_every_rule_has_one_of_the_five_stages():
    assert set(chains.RULE_STAGES.values()) <= set(chains.STAGE_NAMES)
    assert chains.STAGE_NAMES == {1: "Targeted", 2: "Password known", 3: "Suspicious access", 4: "Persistence",
                                  5: "Escalation"}
    assert chains.stage_of("mfa_change") == 4 and chains.stage_of("role_assignment") == 5
    assert chains.stage_of("no_such_rule") is None


def test_a_guessing_campaign_in_which_the_password_worked_is_password_known():
    assert chains.stage_of("distributed_attack", [(30, "Attacker got past the password 1 time(s)")]) == 2
    assert chains.stage_of("password_spray", [(30, "2 successful sign-in(s) from unfamiliar addresses")]) == 2
    assert chains.stage_of("distributed_attack", [(30, "Many addresses tried the password")]) == 1
    # (a reason that took points off says nothing about how far it got)
    assert chains.stage_of("distributed_attack", [(-5, "Attacker got past the password 1 time(s)")]) == 1


def test_an_attacker_address_reused_is_targeting_password_known_or_access_by_what_it_got():
    assert chains.stage_of("hostile_reuse", [(40, "3 successful sign-in(s) from it")]) == 3
    assert chains.stage_of("hostile_reuse", [(30, "The password was right")]) == 2
    assert chains.stage_of("hostile_reuse", [(20, "Tried from a known attacker address")]) == 1


def test_an_applications_own_sign_ins_are_escalation_from_a_new_country_targeting_from_outside_else_nothing():
    assert chains.stage_of("app_signins", [(40, "Signed in from a country it never used (BR)")]) == 5
    assert chains.stage_of("app_signins", [(30, "Its secret tried from outside its usual networks")]) == 1
    assert chains.stage_of("app_signins", [(30, "A new credential in use")]) is None


def test_reactions_are_no_steps_and_a_password_reset_is_still_an_action():
    assert {"account_disabled", "sessions_revoked", "password_reset"} <= chains.NOT_LINKS
    assert "password_reset" not in chains.NOT_ACTIONS and "sessions_revoked" in chains.NOT_ACTIONS


def test_the_fields_that_name_an_actor_or_an_attacker_address_are_read():
    class A:
        fields = {chains.ATTACKER_ADDRESS_FIELD: "203.0.113.77 - a stolen session; 2001:db8::5 - a spray"}

    assert chains.attacker_addresses(A()) == ["203.0.113.77", "2001:db8::5"]
    assert chains._emails("Initiated by Admin@Contoso.com and ben@fabrikam.com") == ["admin@contoso.com", "ben@fabrikam.com"]
