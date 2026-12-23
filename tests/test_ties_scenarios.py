"""Stories RADAR must tell, look-alikes it must leave alone, and the evasions an attacker could try - at the level of
findings with their keys (radar.plugin_api.ProofKey), stored as a scan stores them. Each test name says the result.

How "own" applies to a credential (rule 5, the credential added then): an application's new key is new by definition,
so the key itself is not own when it is registered - unless the plugin knows the addition as the application's routine
(then it marks it own and nothing ties). Whether its use is the application's own is said by where the application
signed in from: the sign-in's address keys. A rotation used from the application's usual networks (own addresses)
ties nothing; the same key used from somewhere new does."""
from datetime import datetime, timedelta, timezone

from radar import ties
from radar.alerts import ACTIVE, MUTED, AlertCenter
from radar.plugin_api import Finding, ProofKey, Severity
from radar.store import Store

NOW = datetime(2026, 11, 20, 12, 0, tzinfo=timezone.utc)
ANNA, BEN, CARL = "anna@contoso.com", "ben@contoso.com", "carl@contoso.com"
ADMIN, HELPDESK, NEW = "admin@contoso.com", "helpdesk@contoso.com", "new.hire@contoso.com"
APP = "app:payroll sync"
OFFICE, HOME, HOTEL = "192.0.2.10", "198.51.100.15", "198.51.100.23"
SESSION = "5f0c2a8e-1111-4a2b-9c3d-0000000000a1"
PHONE = "7d1e9b40-2222-4c5d-8e6f-0000000000b2"
LAPTOP = "7d1e9b40-2222-4c5d-8e6f-0000000000b3"
CREDENTIAL = "c3a7f210-3333-4e8f-9a0b-0000000000c4"


def sev(score):
    return Severity.HIGH if score >= 70 else Severity.MEDIUM if score >= 45 else Severity.LOW if score >= 25 else Severity.INFO


def finding(key, rule, score, hours_ago, user=ANNA, keys=(), **kw):
    return Finding(key=key, rule_id=rule, severity=sev(score), score=score, title=kw.pop("title", f"{rule}: {user}"),
                   occurred_at=NOW - timedelta(hours=hours_ago), fields=kw.pop("fields", {"User": user}),
                   subjects=kw.pop("subjects", [user]), factors=kw.pop("factors", [(score, f"rated {score}")]),
                   keys=list(keys), **kw)


def key(kind, value, own=False, source="sign-in"):
    return ProofKey(kind, value, None, own, source)


def admin_did(key_, rule, score, hours_ago, to, address, who=ADMIN, own=True):
    return finding(key_, rule, score, hours_ago, user=to, subjects=[who, to], fields={"Initiated by": who, "Done to": to},
                   keys=[key("actor", who, source="audit"), key("address", address, own, "audit")])


def run(*findings):
    """Each finding stored by a scan of its own, in the order given (as the logs delivered them)."""
    ac = AlertCenter(Store(":memory:"))
    popped = []
    for f in findings:
        popped += ac.ingest("signin_threats", [f], now=NOW)
    ac.popped = [a.key for a in popped]
    return ac


def alert(ac, key_):
    return next(a for a in ac.recent() if a.key == key_)


def tie(ac, later, earlier):
    return next((t for t in ac.ties_of(later) if t.earlier_key == earlier), None)


def no_ties(ac):
    return ac._store.query_one("SELECT COUNT(*) AS n FROM alert_ties")["n"] == 0


# ================================================================= attacks that must tie
def test_aitm_sign_in_then_mfa_method_added_in_the_same_session_follows_on_by_the_session():
    proxy = "203.0.113.80"
    ac = run(finding("aitm", "aitm_replay", 85, 3, keys=[key("session", SESSION), key("address", proxy)]),
             finding("mfa", "mfa_change", 30, 2.7, keys=[key("session", SESSION, source="matched"),
                                                        key("address", proxy, source="matched")]))
    t = tie(ac, "mfa", "aitm")
    assert (t.kind, t.text) == ("session", "same session")
    assert alert(ac, "mfa").score == 95 and alert(ac, "mfa").severity == Severity.HIGH


def test_device_code_phish_then_a_device_registered_from_the_asking_address_follows_on_and_comes_up():
    asking = "203.0.113.81"
    ac = run(finding("dc", "device_code", 75, 6, keys=[key("address", asking)]),
             finding("reg", "device_registration", 30, 5.5, signal="device_registered",
                     keys=[key("address", asking, source="audit"), key("device", PHONE, source="registered")]))
    t = tie(ac, "reg", "dc")
    assert (t.kind, t.value, t.text) == ("address", asking, "same address, new to the account")
    reg = alert(ac, "reg")                       # a record that is only logged on its own: now a reminder, High
    assert reg.score == 85 and reg.status == ACTIVE and reg.severity == Severity.HIGH and "reg" in ac.popped


def test_mfa_fatigue_approved_then_a_method_added_in_the_same_session_follows_on_by_the_session():
    ac = run(finding("fatigue", "mfa_fatigue", 60, 4, keys=[key("session", SESSION), key("address", "203.0.113.82")]),
             finding("method", "mfa_change", 35, 3.8, keys=[key("session", SESSION, source="matched")]))
    assert tie(ac, "method", "fatigue").kind == "session" and alert(ac, "method").score == 70


def test_password_known_then_an_odd_sign_in_from_elsewhere_follows_on_in_time():
    ac = run(finding("pw", "password_not_completed", 50, 10, keys=[key("address", "203.0.113.90")]),
             finding("odd", "unfamiliar_signin", 35, 4, keys=[key("address", "198.51.100.77")]))
    t = tie(ac, "odd", "pw")
    assert (t.kind, t.text) == (ties.IN_TIME, "nothing shared; it followed within 6 h")
    assert alert(ac, "odd").score == 55                                  # max(35, 50) + 5


def test_password_known_then_an_mfa_method_with_nothing_shared_follows_on_in_time():
    ac = run(finding("pw", "password_not_completed", 40, 8, keys=[key("address", "203.0.113.91")]),
             finding("method", "mfa_change", 30, 6, keys=[key("address", "198.51.100.78", source="matched")]))
    assert tie(ac, "method", "pw").kind == ties.IN_TIME and alert(ac, "method").score == 45


def test_an_app_credential_added_then_the_app_signing_in_with_it_from_a_new_country_follows_on():
    app = dict(user=APP, subjects=[APP], fields={"App": "Payroll Sync"})
    ac = run(finding("cred", "app_credentials", 50, 48, keys=[key("credential", CREDENTIAL, source="registered"),
                                                              key("actor", ADMIN, source="audit"),
                                                              key("address", OFFICE, True, "audit")], **app),
             finding("use", "app_signins", 55, 24, factors=[(55, "Signed in from a country it never used (BR); usual: CA")],
                     keys=[key("credential", CREDENTIAL), key("address", "203.0.113.95")], **app))
    t = tie(ac, "use", "cred")
    assert (t.kind, t.text) == ("credential", "the credential added then") and alert(ac, "use").score == 65


def test_a_device_registered_then_a_sign_in_with_that_device_follows_on():
    ac = run(finding("reg", "device_registration", 30, 20, signal="device_registered",
                     keys=[key("device", PHONE, source="registered"), key("address", "203.0.113.96", source="audit")]),
             finding("signin", "risky_signin", 35, 12, keys=[key("device", PHONE), key("address", "203.0.113.97")]))
    t = tie(ac, "signin", "reg")
    assert (t.kind, t.text) == ("device", "the device registered then") and alert(ac, "signin").score == 45


def test_a_suspected_admin_then_a_role_given_to_another_account_from_the_same_address_follows_on():
    away = "203.0.113.98"
    ac = run(finding("odd", "new_country", 55, 6, user=ADMIN, keys=[key("address", away)]),
             admin_did("role", "role_assignment", 50, 2, to=BEN, address=away, own=False))
    t = tie(ac, "role", "odd")
    assert (t.kind, t.text) == ("address", f"from the address of {ADMIN}'s session") and alert(ac, "role").score == 65


def test_two_accounts_from_one_known_attacker_address_follow_on():
    hostile = "203.0.113.66"
    ac = run(finding("x", "brute_force", 40, 72, keys=[key("attacker", hostile), key("address", hostile)]),
             finding("y", "new_country", 50, 24, user=BEN, keys=[key("attacker", hostile), key("address", hostile)]))
    t = tie(ac, "y", "x")
    assert (t.kind, t.text) == ("attacker", "the same known attacker address") and alert(ac, "y").score == 60


# ================================================================= look-alikes that must not tie
def test_a_trip_new_country_then_another_new_country_and_impossible_travel_ties_nothing():
    ac = run(finding("nc1", "new_country", 35, 30, keys=[key("address", "203.0.113.120")]),
             finding("nc2", "new_country", 40, 10, keys=[key("address", HOTEL)]),
             finding("travel", "impossible_travel", 50, 9, keys=[key("address", HOTEL)]))
    assert no_ties(ac)


def test_new_country_then_mfa_re_registration_from_the_persons_own_device_and_place_ties_nothing():
    ac = run(finding("nc", "new_country", 50, 20, keys=[key("address", HOTEL)]),
             finding("mfa", "mfa_change", 45, 10, keys=[key("address", HOME, True, "matched"), key("device", LAPTOP, True, "matched"),
                                                        key("session", SESSION, True, "matched")]))
    assert no_ties(ac) and alert(ac, "mfa").score == 45


def test_a_new_phone_then_mfa_re_registration_at_the_office_ties_nothing():
    ac = run(finding("reg", "device_registration", 30, 3, signal="device_registered",
                     keys=[key("device", PHONE, source="registered"), key("address", OFFICE, True, "audit")]),
             finding("mfa", "mfa_change", 35, 2.5, keys=[key("address", OFFICE, True, "matched"), key("device", PHONE, source="matched"),
                                                         key("session", SESSION, True, "matched")]))
    assert no_ties(ac) and alert(ac, "reg").status == MUTED


def test_an_admins_batch_of_role_work_with_no_alert_on_the_admin_ties_nothing():
    people = [f"p{i}@contoso.com" for i in range(5)]
    travel = [finding(f"t{i}", "new_country_background", 25, 20, user=p, keys=[key("address", HOTEL)]) for i, p in enumerate(people[:2])]
    roles = [admin_did(f"r{i}", "role_assignment", 45, 5 - i, to=p, address=OFFICE) for i, p in enumerate(people)]
    assert no_ties(run(*travel, *roles))


def test_onboarding_a_temporary_pass_a_method_and_a_device_ties_nothing():
    ac = run(admin_did("tap", "mfa_change", 30, 6, to=NEW, address=OFFICE),
             finding("first", "unfamiliar_signin", 35, 5.5, user=NEW, keys=[key("address", OFFICE, True), key("session", SESSION, True)]),
             finding("reg", "device_registration", 30, 5, user=NEW, signal="device_registered",
                     keys=[key("device", LAPTOP, source="registered"), key("address", OFFICE, True, "audit")]),
             finding("method", "mfa_change", 30, 4.8, user=NEW, keys=[key("address", OFFICE, True, "matched")]),
             finding("laptop", "risky_signin", 30, 4, user=NEW, keys=[key("device", LAPTOP), key("address", OFFICE, True)]))
    assert no_ties(ac)


def test_a_helpdesk_reset_then_a_sign_in_from_home_ties_nothing():
    reset = Finding(key="reset", rule_id="password_resets", severity=Severity.INFO, score=0, signal="password_reset",
                    title=f"Password reset: {ANNA}", occurred_at=NOW - timedelta(hours=3.5), subjects=[ANNA],
                    fields={"Account": ANNA, "Initiated by": HELPDESK})
    ac = run(reset, admin_did("mfareset", "mfa_change", 35, 3, to=ANNA, address=OFFICE, who=HELPDESK),
             finding("home", "unfamiliar_signin", 35, 2, keys=[key("address", HOME, True), key("device", LAPTOP, True)]))
    assert no_ties(ac)


def test_a_developers_device_code_at_one_place_with_no_registration_after_it_ties_nothing():
    ac = run(finding("dc1", "device_code", 50, 8, keys=[key("address", OFFICE, True), key("session", SESSION, True)]),
             finding("legacy", "legacy_auth", 30, 6, keys=[key("address", OFFICE, True)]),
             finding("dc2", "device_code", 50, 2, keys=[key("address", OFFICE, True)]))
    assert no_ties(ac)


def test_an_app_secret_rotation_used_from_the_usual_networks_ties_nothing():
    app = dict(user=APP, subjects=[APP], fields={"App": "Payroll Sync"})
    ac = run(finding("rot", "app_credentials", 30, 26, keys=[key("credential", CREDENTIAL, source="registered"),
                                                             key("actor", ADMIN, source="audit"),
                                                             key("address", OFFICE, True, "audit")], **app),
             finding("use", "app_signins", 30, 24, factors=[(30, "A new credential in use")],
                     keys=[key("credential", CREDENTIAL), key("address", "198.51.100.200", True)], **app))
    assert no_ties(ac)


def test_an_mfa_prompt_reported_by_mistake_from_the_own_laptop_then_a_trip_the_same_day_ties_nothing():
    ac = run(finding("report", "mfa_report", 30, 9, title=f"MFA prompt reported as not theirs: {ANNA} (probably their own sign-in)",
                     keys=[key("address", OFFICE, True), key("device", LAPTOP, True), key("session", SESSION, True)]),
             finding("abroad", "new_country", 50, 3, keys=[key("address", HOTEL)]))
    assert no_ties(ac) and alert(ac, "abroad").score == 50


def test_a_team_at_a_hotel_its_address_shared_by_three_accounts_and_so_own_ties_nothing():
    hotel = [key("address", HOTEL, True)]
    ac = run(*[finding(f"nc-{u[:3]}", "new_country", 50, 10, user=u, keys=hotel) for u in (ANNA, BEN, CARL)],
             finding("nc-admin", "new_country", 55, 10, user=ADMIN, keys=hotel),
             finding("mfa", "mfa_change", 35, 8, keys=hotel),
             admin_did("role", "role_assignment", 50, 6, to=BEN, address=HOTEL))
    assert no_ties(ac)


# ================================================================= evasions: today's honest result
def test_evasion_a_new_address_per_step_with_a_low_first_step_ties_nothing():
    ac = run(finding("s1", "unfamiliar_signin", 35, 6, keys=[key("address", "203.0.113.130")]),
             finding("s2", "mfa_change", 40, 4, keys=[key("address", "203.0.113.131", source="matched")]))
    assert no_ties(ac)


def test_evasion_a_new_address_per_step_both_medium_the_later_a_way_to_stay_within_a_day_follows_on_in_time():
    ac = run(finding("s1", "unfamiliar_signin", 50, 20, keys=[key("address", "203.0.113.132")]),
             finding("s2", "mfa_change", 45, 2, keys=[key("address", "203.0.113.133", source="matched")]))
    t = tie(ac, "s2", "s1")
    assert (t.kind, t.text) == (ties.IN_TIME, "nothing shared; it followed within 18 h") and alert(ac, "s2").score == 55


def test_evasion_steps_more_than_72_hours_apart_tie_nothing_even_from_the_same_address():
    ac = run(finding("s1", "new_country", 55, 80, keys=[key("address", "203.0.113.134")]),
             finding("s2", "mfa_change", 50, 4, keys=[key("address", "203.0.113.134", source="matched")]))
    assert no_ties(ac)


def test_evasion_steps_through_the_victims_own_device_tie_nothing_and_change_no_score():
    ac = run(finding("pw", "password_not_completed", 50, 10, keys=[key("address", "203.0.113.135")]),
             finding("reg", "device_registration", 30, 9, signal="device_registered",
                     keys=[key("device", LAPTOP, True, "registered"), key("address", HOME, True, "audit")]),
             finding("s2", "risky_signin", 50, 4, keys=[key("device", LAPTOP, True), key("address", HOME, True)]))
    assert no_ties(ac) and alert(ac, "s2").score == 50 and alert(ac, "reg").score == 30
